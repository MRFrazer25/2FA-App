import base64
import binascii
import json
import keyring
import os
import uuid
from typing import NamedTuple
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from core import otp

SERVICE_NAME = "2FA App"

# For storing the list of account identifiers
ACCOUNTS_LIST_KEY = "__accounts_list__"
AUTO_LOCK_SETTING_KEY = "__auto_lock_timeout_seconds__"
DEFAULT_AUTO_LOCK_SECONDS = 300 # 5 minutes
MAX_AUTO_LOCK_SECONDS = 24 * 60 * 60 # Longer than any option in Settings; guards against a corrupted value

# Windows Credential Manager rejects values longer than 1280 characters, so larger values
# are split across several entries. json.dumps escapes non-ASCII text, so every character
# stored is a single UTF-16 code unit.
MAX_ENTRY_CHARS = 1000
CHUNKS_MARKER = "__chunks__"
ALTERNATE_CHUNKS_MARKER = "alternate"

# Entries to delete unless they're in the account list: both copies of tokens that are being moved
# to a new data key, and tokens that are being deleted
REPLACED_ENTRIES_KEY = "__replaced_entries__"

# Tokens from before encryption was added that couldn't be read when the others were encrypted
UNENCRYPTED_ENTRIES_KEY = "__unencrypted_entries__"

# What reading a missing, damaged, or undecryptable token can raise. Keyring errors aren't
# included, because the token may be fine then.
UNREADABLE_ERRORS = (InvalidTag, ValueError, KeyError, TypeError, AttributeError)

MIN_SECRET_LENGTH = 16 # 80 bits, the shortest secret commonly issued by services
ENCRYPTED_TOKEN_VERSION = 2
NONCE_SIZE_BYTES = 12
MAX_OLD_KEYS = 4 # The keys are stored together, and more of them might not fit in one entry

class DataKeys(NamedTuple):
    """Keys that encrypt token data, by key ID. New tokens use current_id; older keys only exist
    briefly while tokens are moved to a new key after a PIN or password change, or for longer if
    a token couldn't be read to move it.
    migrated is False only until tokens saved before encryption was added have been
    encrypted; until then unencrypted token entries are accepted. After that they're only
    accepted for the tokens that couldn't be read at the time."""
    keys: dict[str, bytes]
    current_id: str
    migrated: bool = True

    @property
    def current_key(self) -> bytes:
        return self.keys[self.current_id]

# Only held in memory while the app is unlocked
_data_keys: DataKeys | None = None

class LockedError(RuntimeError):
    """Raised when token data is accessed while the app is locked."""

def new_data_keys() -> DataKeys:
    key_id = uuid.uuid4().hex
    return DataKeys({key_id: AESGCM.generate_key(bit_length=256)}, key_id)

def set_data_keys(data_keys: DataKeys):
    global _data_keys
    _data_keys = data_keys

def clear_data_keys():
    global _data_keys
    _data_keys = None

def _require_data_keys() -> DataKeys:
    if _data_keys is None:
        raise LockedError("The app is locked.")
    return _data_keys

def _require_current_data_keys() -> DataKeys:
    """Like _require_data_keys, but also raises LockedError if the PIN or password was changed
    since unlocking, because tokens saved with the replaced key could no longer be read."""
    data_keys = _require_data_keys()
    from core import app_lock # app_lock imports this module
    if app_lock.current_key_id() != data_keys.current_id:
        raise LockedError("Your PIN or password was changed since the app was unlocked. Unlock the app again to continue.")
    return data_keys

def check_token_fields(account_name, issuer_name, secret_key, recovery_codes=None):
    """Raises ValueError unless the names and secret key are non-empty text and the
    recovery codes are text or None."""
    if not account_name or not secret_key or not issuer_name:
        raise ValueError("Account name, issuer name, and secret key cannot be empty.")
    if not all(isinstance(value, str) for value in (account_name, issuer_name, secret_key)) or \
       not isinstance(recovery_codes, str | None):
        raise ValueError("Account name, issuer name, secret key, and recovery codes must be text.")

def normalize_secret_key(secret_key: str, allow_short: bool = False) -> str:
    """Returns the secret as unpadded uppercase Base32. allow_short is for secrets saved by the
    first version, which had no minimum length.

    Raises:
        ValueError: If the secret is too short or is not valid Base32.
    """
    normalized = secret_key.replace(" ", "").upper().rstrip("=")
    if not normalized or (len(normalized) < MIN_SECRET_LENGTH and not allow_short):
        raise ValueError(f"Secret key must be at least {MIN_SECRET_LENGTH} Base32 characters (e.g. JBSWY3DPEHPK3PXP).")
    try:
        base64.b32decode(normalized + "=" * (-len(normalized) % 8))
    except binascii.Error:
        raise ValueError("Secret key is not valid Base32 (letters A-Z and digits 2-7 only).")
    return normalized

def is_same_secret(secret_key: str, other: str) -> bool:
    """Compares two secrets, ignoring formatting."""
    try:
        return normalize_secret_key(secret_key, allow_short=True) == normalize_secret_key(other, allow_short=True)
    except ValueError:
        return False

def _chunk_key(key: str, index: int, alternate: bool = False) -> str:
    """Chunks are stored under one of two sets of names, so a new value never overwrites the chunks in use."""
    return f"{key}#b{index}" if alternate else f"{key}#{index}"

def _stored_chunks(key: str) -> tuple[int, bool]:
    """Returns how many extra chunk entries the value stored under key uses, and whether they
    have the alternate names."""
    raw = keyring.get_password(SERVICE_NAME, key)
    if raw is None:
        return 0, False
    try:
        value = json.loads(raw)
        if isinstance(value, dict) and CHUNKS_MARKER in value:
            return int(value[CHUNKS_MARKER]), value.get(ALTERNATE_CHUNKS_MARKER) is True
    except (ValueError, TypeError):
        pass # Damaged
    return 0, False

def _stored_chunk_count(key: str) -> int:
    return _stored_chunks(key)[0]

def _read_value(key: str):
    """Reads and decodes a JSON value, reassembling it if it was split into chunks.
    Returns None if nothing is stored. Keyring and decoding errors are raised."""
    raw = keyring.get_password(SERVICE_NAME, key)
    if raw is None:
        return None
    value = json.loads(raw)
    if isinstance(value, dict) and CHUNKS_MARKER in value:
        parts = []
        alternate = value.get(ALTERNATE_CHUNKS_MARKER) is True
        for index in range(1, int(value[CHUNKS_MARKER]) + 1):
            part = keyring.get_password(SERVICE_NAME, _chunk_key(key, index, alternate))
            if part is None:
                raise ValueError("A stored value is missing one of its parts.")
            parts.append(part)
        value = json.loads("".join(parts))
    return value

def _write_value(key: str, value):
    """Encodes and stores a JSON value, splitting it into chunks if it is too long for one entry.
    The write to key itself switches from the old value to the new one, so if this is
    interrupted the old value can still be read."""
    text = json.dumps(value)
    old_chunk_count, old_alternate = _stored_chunks(key)

    if len(text) <= MAX_ENTRY_CHARS:
        keyring.set_password(SERVICE_NAME, key, text)
    else:
        alternate = old_chunk_count > 0 and not old_alternate
        parts = [text[i:i + MAX_ENTRY_CHARS] for i in range(0, len(text), MAX_ENTRY_CHARS)]
        marker = {CHUNKS_MARKER: len(parts)}
        if alternate:
            marker[ALTERNATE_CHUNKS_MARKER] = True
        try:
            for index, part in enumerate(parts, start=1):
                keyring.set_password(SERVICE_NAME, _chunk_key(key, index, alternate), part)
            keyring.set_password(SERVICE_NAME, key, json.dumps(marker))
        except Exception:
            try:
                if _stored_chunks(key) != (len(parts), alternate): # Unless it was stored despite the error
                    _delete_chunks(key, len(parts), alternate)
            except Exception:
                pass
            raise

    try:
        _delete_chunks(key, old_chunk_count, old_alternate)
    except Exception as e:
        # The new value is saved, so this must not be reported as a failed write
        print(f"Could not delete parts of a replaced value: {e}")

def _delete_chunks(key: str, count: int, alternate: bool):
    for index in range(1, count + 1):
        _delete_entry(_chunk_key(key, index, alternate))

def _delete_entry(key: str):
    try:
        keyring.delete_password(SERVICE_NAME, key)
    except keyring.errors.PasswordDeleteError:
        if keyring.get_password(SERVICE_NAME, key) is not None:
            raise # Not just already gone; macOS raises this for any failure

def _delete_value(key: str, keep=()):
    """Deletes a value and any chunks it was split into. keep lists entries that are values of their own:
    a token from the first version can be named like a chunk of another (issuer_alice and issuer_alice#1)."""
    stored_count, stored_alternate = _stored_chunks(key)
    for alternate in (False, True):
        count = stored_count if alternate == stored_alternate else 0
        while _chunk_key(key, count + 1, alternate) not in keep and \
              keyring.get_password(SERVICE_NAME, _chunk_key(key, count + 1, alternate)) is not None:
            count += 1 # Left by an interrupted write
        # From last to first, so if this is interrupted the next try still finds the rest
        for index in range(count, 0, -1):
            _delete_entry(_chunk_key(key, index, alternate))
    _delete_entry(key)

def _encrypt_token(identifier: str, data: dict) -> dict:
    """Encrypts token data. The identifier is authenticated too, so an encrypted
    entry can't be swapped in under another token's identifier."""
    data_keys = _require_data_keys()
    nonce = os.urandom(NONCE_SIZE_BYTES)
    ciphertext = AESGCM(data_keys.current_key).encrypt(nonce, json.dumps(data).encode("utf-8"), identifier.encode("utf-8"))
    return {
        "v": ENCRYPTED_TOKEN_VERSION,
        "kid": data_keys.current_id,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ciphertext).decode("ascii"),
    }

def _is_encrypted(stored: dict) -> bool:
    return isinstance(stored, dict) and "ct" in stored

def _decrypt_token(identifier: str, stored: dict) -> dict:
    """Returns the token data from a stored entry, decrypting it if needed. Entries saved before
    encryption was added are returned as-is until they've been encrypted, and rejected after that."""
    if not _is_encrypted(stored):
        if _require_data_keys().migrated and identifier not in _load_unencrypted_identifiers():
            raise InvalidTag() # Unauthenticated, so it could have been planted by anything able to write to the keyring
        return stored
    return _decrypt(identifier, stored)

def _decrypt(identifier: str, stored: dict):
    data_keys = _require_data_keys()
    key = data_keys.keys.get(stored.get("kid"))
    if key is None:
        raise InvalidTag() # Encrypted with a key that isn't unlocked, so it can't be read
    plaintext = AESGCM(key).decrypt(base64.b64decode(stored["nonce"]),
                                                    base64.b64decode(stored["ct"]),
                                                    identifier.encode("utf-8"))
    return json.loads(plaintext)

def save_token_secret(account_name: str, issuer_name: str, secret_key: str, identifier: str = None, recovery_codes: str = None,
                      digits: int = otp.DEFAULT_DIGITS, period: int = otp.DEFAULT_PERIOD, algorithm: str = otp.DEFAULT_ALGORITHM,
                      allow_short_secret: bool = False) -> str:
    """Encrypts and saves a token. If an identifier is provided, it updates that existing token.
    Otherwise, a new token is created.

    Args:
        account_name: The name of the account (e.g., user's email or username).
        issuer_name: The name of the service or issuer (e.g., "Google", "GitHub").
        secret_key: The Base32 encoded secret key for OTP generation.
        identifier: Optional. The existing identifier of the token to update.
                    If None, a new token is created and a new identifier generated.
        recovery_codes: Optional. The recovery codes for the token.
        digits: Code length (6, 7, or 8).
        period: Seconds each code is valid for.
        algorithm: Hash algorithm ("SHA1", "SHA256", or "SHA512").
        allow_short_secret: Accepts a secret below the minimum length, for restoring backups. An
                            existing token can always keep the secret it has.

    Returns:
        The identifier (new or existing) of the saved token.

    Raises:
        ValueError: If a field is empty or invalid.
        LockedError: If the app is locked, or the PIN or password was changed since it was unlocked.
    """
    check_token_fields(account_name, issuer_name, secret_key, recovery_codes)
    if identifier and not allow_short_secret:
        existing = get_token_secret(identifier)
        allow_short_secret = existing is not None and is_same_secret(secret_key, existing["secret_key"])
    secret_key = normalize_secret_key(secret_key, allow_short_secret)
    otp.validate_settings(digits, period, algorithm)
    _require_current_data_keys()

    data = {
        "account_name": account_name,
        "issuer_name": issuer_name,
        "secret_key": secret_key,
        "recovery_codes": recovery_codes,
        "digits": digits,
        "period": period,
        "algorithm": algorithm,
    }
    is_new_token = identifier is None
    try:
        accounts = get_all_token_identifiers()
        if is_new_token:
            # Random identifiers keep account and service names out of the keyring entry names
            identifier = uuid.uuid4().hex

        _write_value(identifier, _encrypt_token(identifier, data))
        try:
            if identifier not in accounts:
                accounts.append(identifier)
                _write_value(ACCOUNTS_LIST_KEY, accounts)
        except Exception:
            # Don't leave a secret behind that the app can't list or delete
            if is_new_token:
                try:
                    if identifier not in get_all_token_identifiers(): # Unless the list was stored despite the error
                        _delete_value(identifier)
                except Exception:
                    pass
            raise
        return identifier
    except keyring.errors.NoKeyringError:
        print("Keyring backend not found. Secure storage is unavailable.")
        raise
    except Exception as e:
        print(f"Error saving secret: {e}")
        raise

def get_token_secret(identifier: str) -> dict | None:
    """Retrieves and decrypts the data for a given token identifier.
    Returns None if the token doesn't exist, can't be read or decrypted, or has invalid fields.

    Raises:
        LockedError: If the app is locked.
    """
    _require_data_keys()
    try:
        return _load_token(identifier)
    except keyring.errors.NoKeyringError:
        print("Keyring backend not found. Secure storage is unavailable.")
        return None
    except InvalidTag:
        print("Error retrieving secret: a token could not be decrypted.")
        return None
    except Exception as e:
        print(f"Error retrieving secret: {e}")
        return None

def _load_token(identifier: str) -> dict:
    """Like get_token_secret, but raises one of UNREADABLE_ERRORS if the token can't be read, or keyring errors."""
    stored = _read_value(identifier)
    if not stored:
        raise ValueError("The token's keyring entry is missing.")
    data = _decrypt_token(identifier, stored)
    check_token_fields(data.get("account_name"), data.get("issuer_name"), data.get("secret_key"), data.get("recovery_codes"))
    settings = {
        "digits": data.get("digits", otp.DEFAULT_DIGITS),
        "period": data.get("period", otp.DEFAULT_PERIOD),
        "algorithm": data.get("algorithm", otp.DEFAULT_ALGORITHM),
    }
    otp.validate_settings(**settings)
    return {
        "identifier": identifier,
        "account_name": data.get("account_name"),
        "issuer_name": data.get("issuer_name"),
        "secret_key": normalize_secret_key(data.get("secret_key"), allow_short=True), # The first version didn't check it
        "recovery_codes": data.get("recovery_codes") or "",
        **settings,
    }

def reencrypt_outdated_tokens() -> int:
    """Encrypts tokens saved before encryption was added, and re-encrypts tokens on an older
    data key with the current one, moving each to a new random identifier. Returns how many
    tokens were rewritten.

    The new copies are written before the account list is switched over, and the old entries
    are only deleted after that, so an interruption never loses a token. Both are recorded
    first, so the next call deletes whichever copies aren't in the list.

    Tokens that can't be read are left as they are. If they're from before encryption was
    added, they're recorded so they can still be encrypted if they become readable.
    """
    data_keys = _require_data_keys()
    accounts = get_all_token_identifiers()
    try:
        _delete_replaced_entries(accounts)
    except Exception as e:
        print(f"Could not delete replaced entries, will try again after moving tokens: {e}")

    if data_keys.migrated:
        unencrypted = _load_unencrypted_identifiers()
    else:
        # The first version named entries issuer_account; the random identifiers used since have no underscore
        unencrypted = [identifier for identifier in accounts if "_" in identifier]
    unreadable = set()
    moved = {} # Old identifier to (new identifier, token data)
    for identifier in accounts:
        try:
            stored = _read_value(identifier)
            if stored is None:
                raise ValueError("The token's keyring entry is missing.")
            if _is_encrypted(stored) and stored.get("kid") == data_keys.current_id:
                continue
            moved[identifier] = (uuid.uuid4().hex, _decrypt_token(identifier, stored))
        except UNREADABLE_ERRORS:
            print("[secure_storage] Warning: Skipping a token that could not be read.")
            unreadable.add(identifier)

    if moved:
        _record_replaced_entries([*moved, *(new_identifier for new_identifier, _ in moved.values())])
        for new_identifier, data in moved.values():
            _write_value(new_identifier, _encrypt_token(new_identifier, data))
        accounts = [moved[identifier][0] if identifier in moved else identifier for identifier in accounts]
        _write_value(ACCOUNTS_LIST_KEY, accounts)
    _save_unencrypted_identifiers([identifier for identifier in unencrypted if identifier in unreadable])
    _delete_replaced_entries(accounts)
    return len(moved)

def _load_unencrypted_identifiers() -> list[str]:
    """Returns the tokens whose entries may still be unencrypted. The list itself is encrypted, so
    it can't be changed to make the app accept other unencrypted entries."""
    try:
        stored = _read_value(UNENCRYPTED_ENTRIES_KEY)
        return _decrypt(UNENCRYPTED_ENTRIES_KEY, stored) if _is_encrypted(stored) else []
    except UNREADABLE_ERRORS:
        return []

def _save_unencrypted_identifiers(identifiers: list[str]):
    if not identifiers:
        _delete_value(UNENCRYPTED_ENTRIES_KEY)
        return
    try:
        stored = _read_value(UNENCRYPTED_ENTRIES_KEY)
    except UNREADABLE_ERRORS:
        stored = None
    if _load_unencrypted_identifiers() != identifiers or stored.get("kid") != _require_data_keys().current_id:
        _write_value(UNENCRYPTED_ENTRIES_KEY, _encrypt_token(UNENCRYPTED_ENTRIES_KEY, identifiers))

def has_unfinished_entries() -> bool:
    """Checks for work reencrypt_outdated_tokens() should try again: entries to delete, or tokens
    that couldn't be read to encrypt them. Keyring errors are raised."""
    return any(keyring.get_password(SERVICE_NAME, key) is not None for key in (REPLACED_ENTRIES_KEY, UNENCRYPTED_ENTRIES_KEY))

def count_unencrypted_tokens() -> int:
    """Returns how many listed tokens couldn't be encrypted because they couldn't be read."""
    return len(set(_load_unencrypted_identifiers()) & set(get_all_token_identifiers()))

def old_keys_still_needed() -> list[str]:
    """Returns the IDs of the older keys that listed tokens may still need: those of tokens that
    couldn't be decrypted, or every older key if a token's entry or the list itself is missing or damaged. Without
    its key, a token could never be read again even if its entry was put back."""
    data_keys = _require_data_keys()
    named = set()
    any_unknown = keyring.get_password(SERVICE_NAME, ACCOUNTS_LIST_KEY) is None
    unencrypted = _load_unencrypted_identifiers()
    for identifier in get_all_token_identifiers():
        try:
            stored = _read_value(identifier)
        except UNREADABLE_ERRORS:
            stored = None
        key_id = str(stored.get("kid")) if _is_encrypted(stored) else None
        if key_id in data_keys.keys:
            named.add(key_id)
        elif identifier not in unencrypted: # Those don't need a key
            any_unknown = True
    old_keys = [key_id for key_id in data_keys.keys if key_id != data_keys.current_id and (any_unknown or key_id in named)]
    # If there are too many, keep those a token names, then the newest
    return sorted(old_keys, key=lambda key_id: key_id in named)[-MAX_OLD_KEYS:]

def _read_replaced_entries() -> list[str]:
    try:
        return _read_value(REPLACED_ENTRIES_KEY) or []
    except UNREADABLE_ERRORS:
        # Deleting the record itself was interrupted, which only starts once its entries are gone
        return []

def _record_replaced_entries(identifiers: list[str]):
    _write_value(REPLACED_ENTRIES_KEY, [*_read_replaced_entries(), *identifiers])

def _delete_replaced_entries(accounts: list[str]):
    """Deletes the recorded entries, except any that are still in the account list."""
    if keyring.get_password(SERVICE_NAME, REPLACED_ENTRIES_KEY) is None:
        return
    if keyring.get_password(SERVICE_NAME, ACCOUNTS_LIST_KEY) is None:
        return # Without the list there's no telling which entries are in use
    for identifier in _read_replaced_entries():
        if identifier not in accounts:
            _delete_value(identifier, keep=accounts)
    _delete_value(REPLACED_ENTRIES_KEY)

def delete_token_secret(identifier: str):
    """Deletes the token secret for a given identifier and removes it from the account list.
    Keyring errors are raised."""
    _delete_tokens([identifier])

def _delete_tokens(identifiers: list[str]):
    """The tokens are recorded, then removed from the list, then deleted. If this is interrupted, a
    token is either still listed and intact, or deleted on the next unlock."""
    _record_replaced_entries(identifiers)
    accounts = [identifier for identifier in get_all_token_identifiers() if identifier not in identifiers]
    _write_value(ACCOUNTS_LIST_KEY, accounts)
    try:
        _delete_replaced_entries(accounts)
    except Exception as e:
        raise RuntimeError("It was removed from the list, but its keyring entry could not be deleted. "
                           f"The app will try again the next time you unlock it. ({e})") from e

def unreadable_identifiers() -> list[str]:
    """Returns the listed tokens whose entries are missing, damaged, or can't be decrypted. Keyring
    errors are raised, so tokens that only can't be read right now aren't mistaken for these."""
    unreadable = []
    for identifier in get_all_token_identifiers():
        try:
            _load_token(identifier)
        except UNREADABLE_ERRORS:
            unreadable.append(identifier)
    return unreadable

def delete_unreadable_tokens(identifiers: list[str]):
    """Deletes the given tokens, except any that can be read. Raises the same errors as delete_token_secret."""
    _require_current_data_keys()
    unreadable = unreadable_identifiers()
    _delete_tokens([identifier for identifier in identifiers if identifier in unreadable])

def get_all_token_identifiers() -> list[str]:
    """Retrieves the list of all account identifiers stored.
    Keyring errors are raised rather than returning an empty list, so a failed read
    can never be mistaken for "no tokens" and written back over the real list."""
    return _read_value(ACCOUNTS_LIST_KEY) or []

def save_auto_lock_setting(timeout_seconds: int):
    """Saves the auto-lock timeout in seconds. Keyring errors are raised."""
    keyring.set_password(SERVICE_NAME, AUTO_LOCK_SETTING_KEY, str(timeout_seconds))

def get_auto_lock_setting() -> int:
    """Retrieves the auto-lock timeout in seconds (0 means disabled). Returns the default if it
    isn't set, can't be read, or is out of range."""
    try:
        timeout_str = keyring.get_password(SERVICE_NAME, AUTO_LOCK_SETTING_KEY)
        if timeout_str is not None:
            timeout = int(timeout_str)
            if 0 <= timeout <= MAX_AUTO_LOCK_SECONDS:
                return timeout
            print("Auto-lock setting is out of range. Using default.")
    except keyring.errors.NoKeyringError:
        pass
    except Exception as e:
        print(f"Error retrieving auto-lock setting: {e}. Using default.")
    return DEFAULT_AUTO_LOCK_SECONDS # Default value

def get_all_token_data() -> list[dict]:
    """
    Retrieves and decrypts the data for every stored token.
    Returns a list of dictionaries, where each dictionary represents a token.
    Raises if the account list can't be read or the app is locked.
    """
    all_data = []
    for identifier in get_all_token_identifiers():
        token_info = get_token_secret(identifier)
        if token_info:
            all_data.append(token_info)
        else:
            print("[secure_storage] Warning: Skipping a token that could not be read during list retrieval.")
    return all_data

def count_unreadable_tokens(tokens: list[dict]) -> int:
    """Returns how many stored tokens are missing from the result of get_all_token_data()."""
    return len(get_all_token_identifiers()) - len(tokens)
