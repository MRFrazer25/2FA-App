import hashlib
import json
import os
import pytest
from keyring.errors import PasswordDeleteError
from core import app_lock, secure_storage as ss
from tests.test_secure_storage import SimulatedCrash, write_legacy_token

def write_legacy_pin(fake_keyring, pin, new_format=False):
    salt = os.urandom(16)
    if new_format:
        pin_hash = hashlib.pbkdf2_hmac("sha256", pin.encode(), salt, 600000)
        fake_keyring.store[(app_lock.SERVICE_NAME, app_lock.LEGACY_PIN_HASH_KEY)] = f"pbkdf2_sha256$600000${salt.hex()}${pin_hash.hex()}"
    else:
        pin_hash = hashlib.pbkdf2_hmac("sha256", pin.encode(), salt, 100000)
        fake_keyring.store[(app_lock.SERVICE_NAME, app_lock.LEGACY_SALT_KEY)] = salt.hex()
        fake_keyring.store[(app_lock.SERVICE_NAME, app_lock.LEGACY_PIN_HASH_KEY)] = pin_hash.hex()

@pytest.mark.parametrize("kind, passcode", [("pin", "123456"), ("pin", "0000000000"), ("password", "abcdefgh"), ("password", "12345678")])
def test_valid_passcodes(kind, passcode):
    app_lock.validate_passcode(kind, passcode)

@pytest.mark.parametrize("kind, passcode", [("pin", "12345"), ("pin", "12345a"), ("password", "short"), ("other", "whatever123")])
def test_invalid_passcodes(kind, passcode):
    with pytest.raises(ValueError):
        app_lock.validate_passcode(kind, passcode)

def test_unlock_with_correct_and_wrong_passcode():
    data_keys = app_lock.create_vault("pin", "246810")
    assert app_lock.has_vault()
    assert app_lock.passcode_kind() == "pin"
    assert app_lock.unlock("246810") == data_keys
    assert app_lock.unlock("246811") is None

def test_vault_record_has_no_plaintext_key(fake_keyring):
    data_keys = app_lock.create_vault("password", "correct horse")
    record = json.loads(fake_keyring.store[(app_lock.SERVICE_NAME, app_lock.VAULT_KEY)])
    assert data_keys.current_key.hex() not in json.dumps(record)
    assert record["kdf"] == "scrypt"

def unlock_and_save_token(passcode, account="alice"):
    data_keys = app_lock.unlock(passcode)
    ss.set_data_keys(data_keys)
    return data_keys, ss.save_token_secret(account, "GitHub", "JBSWY3DPEHPK3PXP")

def test_save_refused_after_stale_keys_left_from_passcode_change(fake_keyring):
    app_lock.create_vault("pin", "246810")
    old_keys, _ = unlock_and_save_token("246810")
    new_keys = app_lock.change_passcode(old_keys, "pin", "135790")
    ss.set_data_keys(old_keys)
    with pytest.raises(ss.LockedError, match="changed"):
        ss.save_token_secret("bob", "GitHub", "JBSWY3DPEHPK3PXP")
    ss.set_data_keys(new_keys)
    [token] = ss.get_all_token_data()
    assert token["account_name"] == "alice"
    assert json.loads(fake_keyring.store[(ss.SERVICE_NAME, token["identifier"])])["kid"] == new_keys.current_id

def test_create_vault_encrypts_legacy_tokens_and_records_migrated(fake_keyring):
    write_legacy_token(fake_keyring, "legacy_one")
    fake_keyring.store[(ss.SERVICE_NAME, ss.ACCOUNTS_LIST_KEY)] = json.dumps(["legacy_one"])
    keys = app_lock.create_vault("pin", "246810")
    assert keys.migrated is True
    record = json.loads(fake_keyring.store[(app_lock.SERVICE_NAME, app_lock.VAULT_KEY)])
    assert record["migrated"] is True
    assert app_lock.current_key_id() == keys.current_id
    [token] = ss.get_all_token_data()
    assert token["account_name"] == "legacy@example.com"
    assert "legacy_one" not in fake_keyring.entries(ss.SERVICE_NAME)

def test_failed_plaintext_migration_retries_on_unlock(fake_keyring, monkeypatch):
    write_legacy_token(fake_keyring, "legacy_one")
    fake_keyring.store[(ss.SERVICE_NAME, ss.ACCOUNTS_LIST_KEY)] = json.dumps(["legacy_one"])
    real_reencrypt = ss.reencrypt_outdated_tokens
    monkeypatch.setattr(ss, "reencrypt_outdated_tokens", lambda: (_ for _ in ()).throw(OSError("simulated crash")))
    keys = app_lock.create_vault("pin", "246810")
    assert keys.migrated is False
    assert ss.get_token_secret("legacy_one")["account_name"] == "legacy@example.com"
    monkeypatch.setattr(ss, "reencrypt_outdated_tokens", real_reencrypt)
    finished = app_lock.unlock("246810")
    assert finished.migrated is True
    [token] = ss.get_all_token_data()
    assert token["account_name"] == "legacy@example.com"
    assert "legacy_one" not in fake_keyring.entries(ss.SERVICE_NAME)

def test_migrated_flag_cannot_be_cleared_without_passcode(fake_keyring):
    app_lock.create_vault("pin", "246810")
    record = json.loads(fake_keyring.store[(app_lock.SERVICE_NAME, app_lock.VAULT_KEY)])
    record["migrated"] = False
    fake_keyring.store[(app_lock.SERVICE_NAME, app_lock.VAULT_KEY)] = json.dumps(record)
    assert app_lock.unlock("246810") is None

def test_changing_passcode_replaces_data_key(fake_keyring):
    app_lock.create_vault("pin", "246810")
    old_keys, _ = unlock_and_save_token("246810")
    old_vault_copy = fake_keyring.store[(app_lock.SERVICE_NAME, app_lock.VAULT_KEY)]

    new_keys = app_lock.change_passcode(old_keys, "password", "a much longer password")

    assert app_lock.passcode_kind() == "password"
    assert app_lock.unlock("246810") is None
    assert app_lock.unlock("a much longer password") == new_keys
    assert new_keys.current_key != old_keys.current_key
    assert ss._data_keys == new_keys
    [token] = ss.get_all_token_data()
    assert token["account_name"] == "alice"
    stored = json.loads(fake_keyring.store[(ss.SERVICE_NAME, token["identifier"])])
    assert stored["kid"] == new_keys.current_id
    assert len(json.loads(fake_keyring.store[(app_lock.SERVICE_NAME, app_lock.VAULT_KEY)])["keys"]) == 1

    # An old copy of the vault plus the old PIN can't read tokens saved after the change
    fake_keyring.store[(app_lock.SERVICE_NAME, app_lock.VAULT_KEY)] = old_vault_copy
    ss.set_data_keys(app_lock.unlock("246810"))
    assert ss.get_token_secret(token["identifier"]) is None

def test_interrupted_passcode_change_finishes_on_next_unlock(fake_keyring, monkeypatch):
    app_lock.create_vault("pin", "246810")
    old_keys, _ = unlock_and_save_token("246810")
    real_reencrypt = ss.reencrypt_outdated_tokens
    def crash():
        raise OSError("simulated crash while moving tokens")
    monkeypatch.setattr(ss, "reencrypt_outdated_tokens", crash)

    staged = app_lock.change_passcode(old_keys, "pin", "135790")

    # The new PIN already works, both keys are kept, and the token is still readable
    assert len(staged.keys) == 2
    assert app_lock.unlock("246810") is None
    assert ss.get_all_token_data()[0]["account_name"] == "alice"

    monkeypatch.setattr(ss, "reencrypt_outdated_tokens", real_reencrypt)
    assert staged.migrated is True
    finished = app_lock.unlock("135790")
    assert len(finished.keys) == 1 and finished.current_id == staged.current_id
    assert len(json.loads(fake_keyring.store[(app_lock.SERVICE_NAME, app_lock.VAULT_KEY)])["keys"]) == 1
    [token] = ss.get_all_token_data()
    assert json.loads(fake_keyring.store[(ss.SERVICE_NAME, token["identifier"])])["kid"] == finished.current_id

class FakeClock:
    def __init__(self, monkeypatch):
        self.now = 1_000_000.0
        monkeypatch.setattr(app_lock.time, "time", lambda: self.now)

def test_lockout_starts_after_three_wrong_attempts_and_doubles(monkeypatch):
    clock = FakeClock(monkeypatch)
    app_lock.create_vault("pin", "246810")
    assert app_lock.attempts_before_lockout() == 3
    for expected_left in (2, 1):
        assert app_lock.unlock("000000") is None
        assert app_lock.attempts_before_lockout() == expected_left
        assert app_lock.seconds_locked_out() == 0

    assert app_lock.unlock("000000") is None
    assert app_lock.seconds_locked_out() == 30
    with pytest.raises(app_lock.LockedOutError):
        app_lock.unlock("246810") # Even the right PIN waits

    clock.now += 30
    assert app_lock.unlock("000000") is None
    assert app_lock.seconds_locked_out() == 60

def test_lockout_is_capped_and_survives_restart(monkeypatch, fake_keyring):
    clock = FakeClock(monkeypatch)
    app_lock.create_vault("pin", "246810")
    for _ in range(20):
        clock.now += app_lock.MAX_LOCKOUT_SECONDS
        assert app_lock.unlock("000000") is None
    assert app_lock.seconds_locked_out() == app_lock.MAX_LOCKOUT_SECONDS
    # Stored in the keyring, so nothing in memory needs to survive; moving the clock back can't extend it
    assert app_lock.LOCKOUT_KEY in fake_keyring.entries(app_lock.SERVICE_NAME)
    clock.now -= 10 ** 6
    assert app_lock.seconds_locked_out() == app_lock.MAX_LOCKOUT_SECONDS

def test_correct_passcode_resets_failures(monkeypatch, fake_keyring):
    FakeClock(monkeypatch)
    app_lock.create_vault("pin", "246810")
    app_lock.unlock("000000")
    app_lock.unlock("000000")
    assert app_lock.unlock("246810") is not None
    assert app_lock.attempts_before_lockout() == 3
    assert app_lock.LOCKOUT_KEY not in fake_keyring.entries(app_lock.SERVICE_NAME)

def test_unreadable_lockout_entry_is_ignored(fake_keyring):
    fake_keyring.store[(app_lock.SERVICE_NAME, app_lock.LOCKOUT_KEY)] = "not json"
    assert app_lock.seconds_locked_out() == 0
    assert app_lock.attempts_before_lockout() == 3

def test_legacy_pin_uses_the_same_lockout(monkeypatch, fake_keyring):
    FakeClock(monkeypatch)
    write_legacy_pin(fake_keyring, "1234")
    for _ in range(3):
        assert not app_lock.verify_legacy_pin("9999")
    with pytest.raises(app_lock.LockedOutError):
        app_lock.verify_legacy_pin("1234")

@pytest.mark.parametrize("seconds, text", [(1, "1 second"), (30, "30 seconds"), (60, "1 min 00 s"), (900, "15 min 00 s")])
def test_format_wait(seconds, text):
    assert app_lock.format_wait(seconds) == text

def test_has_vault_raises_on_keyring_error(fake_keyring):
    fake_keyring.fail_reads = True
    with pytest.raises(RuntimeError):
        app_lock.has_vault()

@pytest.mark.parametrize("new_format", [False, True])
def test_legacy_pin_verification(fake_keyring, new_format):
    write_legacy_pin(fake_keyring, "1234", new_format)
    assert not app_lock.has_vault()
    assert app_lock.has_legacy_pin()
    assert app_lock.verify_legacy_pin("1234")
    assert not app_lock.verify_legacy_pin("4321")

def test_creating_vault_removes_legacy_pin(fake_keyring):
    write_legacy_pin(fake_keyring, "123456")
    app_lock.create_vault("pin", "123456")
    assert not app_lock.has_legacy_pin()
    assert set(fake_keyring.entries(app_lock.SERVICE_NAME)) == {app_lock.VAULT_KEY}

@pytest.mark.parametrize("pin, kind", [("123456", "pin"), ("abcdefgh", "password"), ("1234", None), ("abc123", None)])
def test_legacy_pin_kind(pin, kind):
    assert app_lock.legacy_pin_kind(pin) == kind

def test_moving_the_clock_back_does_not_extend_the_wait(monkeypatch):
    clock = FakeClock(monkeypatch)
    app_lock.create_vault("pin", "246810")
    for _ in range(3):
        app_lock.unlock("000000")
    clock.now -= 2 * 60 * 60 # e.g. a clock that was two hours ahead is corrected
    assert app_lock.seconds_locked_out() == app_lock.MAX_LOCKOUT_SECONDS
    clock.now += app_lock.MAX_LOCKOUT_SECONDS - 1
    assert app_lock.seconds_locked_out() == 1
    clock.now += 1
    assert app_lock.seconds_locked_out() == 0
    assert app_lock.unlock("246810") is not None

@pytest.mark.parametrize("interrupted_by", [SimulatedCrash, OSError])
def test_unencrypted_entries_are_deleted_after_an_interrupted_upgrade(fake_keyring, monkeypatch, interrupted_by):
    """Stopping after the encrypted copies are in use but before the originals are deleted must not leave
    the originals behind for good."""
    write_legacy_token(fake_keyring, "legacy_one")
    write_legacy_token(fake_keyring, "legacy_two")
    fake_keyring.store[(ss.SERVICE_NAME, ss.ACCOUNTS_LIST_KEY)] = json.dumps(["legacy_one", "legacy_two"])
    real_delete = fake_keyring.delete_password
    def interrupted_delete(service, username):
        if username == "legacy_two":
            raise interrupted_by()
        real_delete(service, username)
    monkeypatch.setattr(fake_keyring, "delete_password", interrupted_delete)
    try:
        app_lock.create_vault("pin", "246810")
    except SimulatedCrash:
        pass
    monkeypatch.setattr(fake_keyring, "delete_password", real_delete)

    assert app_lock.unlock("246810").migrated is True
    assert len(ss.get_all_token_data()) == 2
    entries = fake_keyring.entries(ss.SERVICE_NAME)
    assert "legacy_two" not in entries and "old-code" not in "".join(entries.values())
    assert set(entries) == {ss.ACCOUNTS_LIST_KEY, *ss.get_all_token_identifiers()}

def test_interrupted_upgrade_never_deletes_a_token_still_in_the_list(fake_keyring, monkeypatch):
    write_legacy_token(fake_keyring, "legacy_one")
    fake_keyring.store[(ss.SERVICE_NAME, ss.ACCOUNTS_LIST_KEY)] = json.dumps(["legacy_one"])
    real_set = fake_keyring.set_password
    def interrupted_set(service, username, password):
        if username == ss.ACCOUNTS_LIST_KEY:
            raise SimulatedCrash()
        real_set(service, username, password)
    monkeypatch.setattr(fake_keyring, "set_password", interrupted_set)
    with pytest.raises(SimulatedCrash):
        app_lock.create_vault("pin", "246810")
    monkeypatch.setattr(fake_keyring, "set_password", real_set)

    app_lock.unlock("246810")
    [token] = ss.get_all_token_data()
    assert token["account_name"] == "legacy@example.com"
    assert "legacy_one" not in fake_keyring.entries(ss.SERVICE_NAME)


def vault_key_count(fake_keyring):
    return len(json.loads(fake_keyring.store[(app_lock.SERVICE_NAME, app_lock.VAULT_KEY)])["keys"])

@pytest.mark.parametrize("problem", ["none", "damaged", "missing", "not JSON"])
def test_passcode_change_keeps_the_key_of_a_token_it_could_not_read(fake_keyring, problem):
    """The token can still be opened if its entry is put back later, e.g. from a copy of the keyring."""
    app_lock.create_vault("pin", "246810")
    keys, _ = unlock_and_save_token("246810")
    _, identifier = unlock_and_save_token("246810", account="bob")
    entry = (ss.SERVICE_NAME, identifier)
    original = fake_keyring.store[entry]
    if problem == "damaged":
        fake_keyring.store[entry] = json.dumps({**json.loads(original), "ct": "AAAA"})
    elif problem == "missing":
        del fake_keyring.store[entry]
    elif problem == "not JSON":
        fake_keyring.store[entry] = original[:50]

    changed = app_lock.change_passcode(keys, "pin", "135790")
    assert "alice" in [token["account_name"] for token in ss.get_all_token_data()]
    alice = ss.get_all_token_data()[0]["identifier"]
    assert json.loads(fake_keyring.store[(ss.SERVICE_NAME, alice)])["kid"] == changed.current_id
    if problem == "none":
        assert vault_key_count(fake_keyring) == 1
        return
    app_lock.unlock("135790") # Unlocking again doesn't drop it either

    fake_keyring.store[entry] = original
    assert app_lock.unlock("135790").current_id == changed.current_id
    assert [token["account_name"] for token in ss.get_all_token_data()] == ["alice", "bob"]
    # Moved to the current key, so the old one is no longer needed
    assert vault_key_count(fake_keyring) == 1

@pytest.mark.parametrize("problem", ["damaged", "missing"])
def test_passcode_can_still_be_changed_many_times_with_an_unreadable_token(fake_keyring, problem):
    """Old keys must not pile up until the vault is too large for Windows to store."""
    app_lock.create_vault("pin", "246810")
    keys, identifier = unlock_and_save_token("246810")
    unlock_and_save_token("246810", account="bob")
    entry = (ss.SERVICE_NAME, identifier)
    original = fake_keyring.store[entry]
    if problem == "damaged":
        fake_keyring.store[entry] = json.dumps({**json.loads(original), "ct": "AAAA"})
    else:
        del fake_keyring.store[entry]
    for number in range(12):
        keys = app_lock.change_passcode(keys, "pin", f"13579{number:02}")
        assert [token["account_name"] for token in ss.get_all_token_data()] == ["bob"]
    assert app_lock.unlock("1357911") is not None
    if problem == "damaged": # It says which key it needs, so that one is kept however often the PIN changes
        fake_keyring.store[entry] = original
        app_lock.unlock("1357911")
        assert len(ss.get_all_token_data()) == 2

@pytest.mark.parametrize("deletion", range(1, 6))
def test_every_part_of_a_replaced_token_is_deleted_after_an_interruption(fake_keyring, monkeypatch, deletion):
    app_lock.create_vault("pin", "246810")
    keys = app_lock.unlock("246810")
    ss.set_data_keys(keys)
    ss.save_token_secret("alice", "GitHub", "JBSWY3DPEHPK3PXP", recovery_codes="old " * 500)
    real_delete = fake_keyring.delete_password
    count = []
    def interrupted_delete(service, username):
        if service == ss.SERVICE_NAME:
            count.append(username)
            if len(count) == deletion:
                raise SimulatedCrash()
        real_delete(service, username)
    monkeypatch.setattr(fake_keyring, "delete_password", interrupted_delete)
    with pytest.raises(SimulatedCrash):
        app_lock.change_passcode(keys, "pin", "135790")
    monkeypatch.setattr(fake_keyring, "delete_password", real_delete)

    app_lock.unlock("135790")
    [token] = ss.get_all_token_data()
    assert token["recovery_codes"] == "old " * 500
    assert {name.split("#")[0] for name in fake_keyring.entries(ss.SERVICE_NAME)} == {ss.ACCOUNTS_LIST_KEY, token["identifier"]}

def test_unencrypted_entry_that_could_not_be_deleted_is_tried_again(fake_keyring, monkeypatch):
    """macOS reports every failed delete, not only a missing entry, as PasswordDeleteError."""
    write_legacy_token(fake_keyring, "legacy_one")
    fake_keyring.store[(ss.SERVICE_NAME, ss.ACCOUNTS_LIST_KEY)] = json.dumps(["legacy_one"])
    real_delete = fake_keyring.delete_password
    def refused(service, username):
        raise PasswordDeleteError("Can't delete password in keychain")
    monkeypatch.setattr(fake_keyring, "delete_password", refused)
    app_lock.create_vault("pin", "246810")
    monkeypatch.setattr(fake_keyring, "delete_password", real_delete)
    app_lock.unlock("246810")
    assert "legacy_one" not in fake_keyring.entries(ss.SERVICE_NAME)
    assert len(ss.get_all_token_data()) == 1


def id_of(number):
    return f"example_service_a.user.with.a.fairly.long.address{number:02}@mail.example.com"

DAMAGED, MISSING = id_of(5), id_of(7)

@pytest.fixture
def unfinished_upgrade(fake_keyring):
    """Keyring contents made by running the first version and then 1.0.0 with made-up accounts: 14 unencrypted
    tokens, one of them damaged and one missing, which made 1.0.0 stop encrypting them, and a token added since."""
    path = os.path.join(os.path.dirname(__file__), "data", "unfinished_v1.0.0_upgrade.json")
    with open(path, encoding="utf-8") as f:
        for service, name, value in json.load(f):
            fake_keyring.store[(service, name)] = value
    # 1.0.0 also left encrypted copies that it didn't list
    listed = json.loads("".join(fake_keyring.store[(ss.SERVICE_NAME, f"{ss.ACCOUNTS_LIST_KEY}#{i}")] for i in (1, 2)))
    known = {ss.ACCOUNTS_LIST_KEY, *listed}
    for service, name in list(fake_keyring.store):
        if service == ss.SERVICE_NAME and name.split("#")[0] not in known:
            del fake_keyring.store[(service, name)]
    return fake_keyring

def check_upgraded(fake_keyring):
    """Everything readable is encrypted, and only the damaged entry and entries in use are left."""
    tokens = ss.get_all_token_data()
    assert sorted(t["recovery_codes"] for t in tokens) == sorted(
        [f"plain-code-{i:02}" for i in range(14) if i not in (5, 7)] + [("long " * 300)])
    entries = fake_keyring.entries(ss.SERVICE_NAME)
    assert {name for name, value in entries.items() if "plain-code" in value or "JBSWY3DP" in value} == {DAMAGED}
    assert set(ss.get_all_token_identifiers()) == {DAMAGED, MISSING, *(t["identifier"] for t in tokens)}
    assert {name.split("#")[0] for name in entries} - set(ss.get_all_token_identifiers()) == {
        ss.ACCOUNTS_LIST_KEY, "__unencrypted_entries__"}

def test_one_damaged_token_does_not_keep_the_others_unencrypted(unfinished_upgrade):
    damaged = unfinished_upgrade.store[(ss.SERVICE_NAME, DAMAGED)]
    assert app_lock.unlock("correct horse").migrated is True
    check_upgraded(unfinished_upgrade)
    count = len(unfinished_upgrade.store)
    for _ in range(3):
        app_lock.unlock("correct horse")
    assert len(unfinished_upgrade.store) == count # Trying again doesn't leave more copies
    assert unfinished_upgrade.store[(ss.SERVICE_NAME, DAMAGED)] == damaged

@pytest.mark.parametrize("change_first", [False, True])
def test_damaged_and_missing_tokens_are_encrypted_once_readable(unfinished_upgrade, change_first):
    keys = app_lock.unlock("correct horse")
    if change_first:
        app_lock.change_passcode(keys, "pin", "135790")
    for number in (5, 7):
        write_legacy_token(unfinished_upgrade, id_of(number), recovery_codes=f"plain-code-{number:02}")
    keys = app_lock.unlock("135790" if change_first else "correct horse")
    assert len(keys.keys) == 1 and len(ss.get_all_token_data()) == 15
    entries = unfinished_upgrade.entries(ss.SERVICE_NAME)
    assert "plain-code" not in "".join(entries.values())
    assert {name.split("#")[0] for name in entries} == {ss.ACCOUNTS_LIST_KEY, *ss.get_all_token_identifiers()}

def test_unencrypted_entries_are_only_accepted_for_the_tokens_that_were_unreadable(unfinished_upgrade):
    app_lock.unlock("correct horse")
    healthy = next(t["identifier"] for t in ss.get_all_token_data() if t["recovery_codes"] == "plain-code-00")
    planted = "example_service_planted@example.com"
    ss._write_value(ss.ACCOUNTS_LIST_KEY, [*ss.get_all_token_identifiers(), planted])
    write_legacy_token(unfinished_upgrade, healthy) # Overwrites the encrypted token
    write_legacy_token(unfinished_upgrade, planted)
    for _ in range(2):
        app_lock.unlock("correct horse")
        assert len(ss.get_all_token_data()) == 12
        assert ss.get_token_secret(healthy) is None and ss.get_token_secret(planted) is None

def test_list_of_tokens_still_to_encrypt_cannot_be_forged(unfinished_upgrade):
    app_lock.unlock("correct horse")
    unfinished_upgrade.store[(ss.SERVICE_NAME, "__unencrypted_entries__")] = json.dumps(["a_b"])
    ss._write_value(ss.ACCOUNTS_LIST_KEY, [*ss.get_all_token_identifiers(), "a_b"])
    write_legacy_token(unfinished_upgrade, "a_b")
    app_lock.unlock("correct horse")
    assert ss.get_token_secret("a_b") is None and len(ss.get_all_token_data()) == 13

def crash_at(monkeypatch, fake_keyring, step, error=SimulatedCrash):
    """Stops at the given write or delete, counted together. Returns (the calls made, a function that undoes it)."""
    calls = []
    real = {name: getattr(fake_keyring, name) for name in ("set_password", "delete_password")}
    def wrap(name):
        def call(service, username, *args):
            calls.append(username)
            if len(calls) == step:
                raise error()
            return real[name](service, username, *args)
        return call
    for name in real:
        monkeypatch.setattr(fake_keyring, name, wrap(name))
    def restore():
        for name, method in real.items():
            monkeypatch.setattr(fake_keyring, name, method)
    return calls, restore

@pytest.mark.parametrize("error", [SimulatedCrash, OSError])
def test_upgrade_interrupted_at_every_step_loses_nothing(unfinished_upgrade, monkeypatch, error):
    start = dict(unfinished_upgrade.store)
    step = 0
    while True:
        step += 1
        unfinished_upgrade.store.clear()
        unfinished_upgrade.store.update(start)
        calls, restore = crash_at(monkeypatch, unfinished_upgrade, step, error)
        try:
            unlocked = app_lock.unlock("correct horse")
        except (SimulatedCrash, OSError):
            unlocked = None # Stopped, or shown as an error
        restore()
        # If the app opened, everything is readable right away, and the next unlock finishes the rest
        if unlocked:
            assert len(ss.get_all_token_data()) == 13
        assert app_lock.unlock("correct horse").migrated is True
        check_upgraded(unfinished_upgrade)
        if len(calls) < step:
            break
    assert step > 30

@pytest.mark.parametrize("error", [SimulatedCrash, OSError])
def test_passcode_change_interrupted_at_every_step_loses_nothing(unfinished_upgrade, monkeypatch, error):
    app_lock.unlock("correct horse")
    start = dict(unfinished_upgrade.store)
    step = 0
    while True:
        step += 1
        unfinished_upgrade.store.clear()
        unfinished_upgrade.store.update(start)
        keys = app_lock.unlock("correct horse")
        calls, restore = crash_at(monkeypatch, unfinished_upgrade, step, error)
        try:
            app_lock.change_passcode(keys, "pin", "135790")
        except (SimulatedCrash, OSError):
            pass
        restore()
        keys = app_lock.unlock("135790") or app_lock.unlock("correct horse")
        assert len(keys.keys) == 1
        check_upgraded(unfinished_upgrade)
        if len(calls) < step:
            break
    assert step > 30

@pytest.mark.parametrize("field, value", [("ct", "not base64!"), ("nonce", None), ("nonce", "AAAA")])
def test_damaged_encrypted_token_does_not_stop_a_passcode_change(fake_keyring, field, value):
    app_lock.create_vault("pin", "246810")
    keys, identifier = unlock_and_save_token("246810")
    unlock_and_save_token("246810", account="bob")
    entry = (ss.SERVICE_NAME, identifier)
    stored = json.loads(fake_keyring.store[entry])
    fake_keyring.store[entry] = json.dumps({**stored, field: value})
    keys = app_lock.change_passcode(keys, "pin", "135790")
    [token] = ss.get_all_token_data()
    assert json.loads(fake_keyring.store[(ss.SERVICE_NAME, token["identifier"])])["kid"] == keys.current_id
    assert vault_key_count(fake_keyring) == 2 # The damaged token's key is kept

@pytest.mark.parametrize("locked_until", ["NaN", float("nan")])
def test_lockout_entry_without_a_real_time_is_ignored(fake_keyring, locked_until):
    data_keys = app_lock.create_vault("pin", "246810")
    fake_keyring.store[(app_lock.SERVICE_NAME, app_lock.LOCKOUT_KEY)] = json.dumps({"failures": 3, "locked_until": locked_until})
    assert app_lock.seconds_locked_out() == 0
    assert app_lock.unlock("246810") == data_keys

@pytest.mark.parametrize("passcode", ["246810", "000000"])
def test_vault_without_its_current_key_never_unlocks(fake_keyring, passcode):
    app_lock.create_vault("pin", "246810")
    entry = (app_lock.SERVICE_NAME, app_lock.VAULT_KEY)
    fake_keyring.store[entry] = json.dumps(json.loads(fake_keyring.store[entry]) | {"keys": {}})
    assert app_lock.unlock(passcode) is None
    assert app_lock.attempts_before_lockout() == app_lock.FAILURES_BEFORE_LOCKOUT - 1

def test_token_with_a_damaged_key_id_is_readable_once_repaired_after_a_passcode_change(fake_keyring):
    app_lock.create_vault("pin", "246810")
    data_keys, identifier = unlock_and_save_token("246810")
    entry = (ss.SERVICE_NAME, identifier)
    good = fake_keyring.store[entry]
    fake_keyring.store[entry] = json.dumps(json.loads(good) | {"kid": "damaged"})
    ss.set_data_keys(app_lock.change_passcode(data_keys, "pin", "135790"))
    fake_keyring.store[entry] = good
    ss.set_data_keys(app_lock.unlock("135790"))
    assert [token["account_name"] for token in ss.get_all_token_data()] == ["alice"]

def test_migrated_flag_cannot_be_cleared_by_renaming_the_key(fake_keyring):
    app_lock.create_vault("pin", "246810")
    _, identifier = unlock_and_save_token("246810")
    vault, token = (app_lock.SERVICE_NAME, app_lock.VAULT_KEY), (ss.SERVICE_NAME, identifier)
    record = json.loads(fake_keyring.store[vault])
    renamed = record["current"] + app_lock.MIGRATED_ASSOCIATED_DATA.decode()
    record |= {"migrated": False, "current": renamed, "keys": {renamed: record["keys"][record["current"]]}}
    fake_keyring.store[vault] = json.dumps(record)
    fake_keyring.store[token] = json.dumps(json.loads(fake_keyring.store[token]) | {"kid": renamed})
    write_legacy_token(fake_keyring, "planted")
    fake_keyring.store[(ss.SERVICE_NAME, ss.ACCOUNTS_LIST_KEY)] = json.dumps([identifier, "planted"])
    assert app_lock.unlock("246810") is None

def test_passcode_change_keeps_old_keys_while_the_account_list_is_missing(fake_keyring):
    app_lock.create_vault("pin", "246810")
    data_keys, _ = unlock_and_save_token("246810")
    entry = (ss.SERVICE_NAME, ss.ACCOUNTS_LIST_KEY)
    accounts = fake_keyring.store.pop(entry)
    ss.set_data_keys(app_lock.change_passcode(data_keys, "pin", "135790"))
    fake_keyring.store[entry] = accounts
    ss.set_data_keys(app_lock.unlock("135790"))
    assert [token["account_name"] for token in ss.get_all_token_data()] == ["alice"]
    assert vault_key_count(fake_keyring) == 1
