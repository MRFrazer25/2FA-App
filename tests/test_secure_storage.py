import json
import pytest
from core import app_lock, secure_storage as ss

SECRET = "JBSWY3DPEHPK3PXP"

def save(account="alice@example.com", issuer="GitHub", **kwargs):
    return ss.save_token_secret(account, issuer, SECRET, **kwargs)

def test_save_and_read_back(unlocked):
    identifier = save(recovery_codes="code-1\ncode-2", digits=8, period=60, algorithm="SHA256")
    token = ss.get_token_secret(identifier)
    assert token["account_name"] == "alice@example.com"
    assert token["issuer_name"] == "GitHub"
    assert token["secret_key"] == SECRET
    assert token["recovery_codes"] == "code-1\ncode-2"
    assert (token["digits"], token["period"], token["algorithm"]) == (8, 60, "SHA256")

def test_secrets_and_names_are_encrypted_at_rest(unlocked, fake_keyring):
    identifier = save(recovery_codes="my-recovery-code")
    stored = "".join(fake_keyring.entries(ss.SERVICE_NAME).values())
    for plaintext in (SECRET, "my-recovery-code", "alice@example.com", "GitHub"):
        assert plaintext not in stored
    assert "alice" not in identifier and "github" not in identifier.lower()

def test_locked_storage_refuses_access(unlocked):
    identifier = save()
    ss.clear_data_keys()
    with pytest.raises(ss.LockedError):
        ss.get_token_secret(identifier)
    with pytest.raises(ss.LockedError):
        save()

def test_wrong_key_cannot_decrypt(unlocked):
    identifier = save()
    ss.set_data_keys(ss.DataKeys({unlocked.current_id: b"\x00" * 32}, unlocked.current_id))
    assert ss.get_token_secret(identifier) is None

def test_encrypted_entries_cannot_be_swapped(unlocked, fake_keyring):
    first = save(account="first")
    second = save(account="second")
    entries = fake_keyring.store
    entries[(ss.SERVICE_NAME, first)], entries[(ss.SERVICE_NAME, second)] = \
        entries[(ss.SERVICE_NAME, second)], entries[(ss.SERVICE_NAME, first)]
    assert ss.get_token_secret(first) is None
    assert ss.get_token_secret(second) is None

def test_many_tokens_beyond_windows_size_limit(unlocked):
    identifiers = [save(account=f"someone.with.a.long.name{i}@example.com", issuer="Some Long Issuer Name") for i in range(150)]
    assert ss.get_all_token_identifiers() == identifiers
    assert len(ss.get_all_token_data()) == 150
    assert ss._stored_chunk_count(ss.ACCOUNTS_LIST_KEY) > 1

def test_large_recovery_codes_are_chunked_and_cleaned_up(unlocked, fake_keyring):
    big = "\n".join(f"code-{i:04d}-abcdefghij" for i in range(200))
    identifier = save(recovery_codes=big)
    assert ss.get_token_secret(identifier)["recovery_codes"] == big
    assert ss._stored_chunk_count(identifier) > 1

    save(identifier=identifier, recovery_codes="small")
    assert ss.get_token_secret(identifier)["recovery_codes"] == "small"
    assert not any(key.startswith(identifier + "#") for key in fake_keyring.entries(ss.SERVICE_NAME))

def test_delete_removes_entry_chunks_and_list_item(unlocked, fake_keyring):
    identifier = save(recovery_codes="x" * 3000)
    ss.delete_token_secret(identifier)
    assert ss.get_all_token_identifiers() == []
    assert not any(key.startswith(identifier) for key in fake_keyring.entries(ss.SERVICE_NAME))

def test_shrinking_list_removes_stale_chunks(unlocked, fake_keyring):
    identifiers = [save(account=f"user{i}") for i in range(60)]
    for identifier in identifiers:
        ss.delete_token_secret(identifier)
    assert not any(key.startswith(ss.ACCOUNTS_LIST_KEY + "#") for key in fake_keyring.entries(ss.SERVICE_NAME))

def test_read_failure_does_not_wipe_token_list(unlocked, fake_keyring):
    identifier = save()
    fake_keyring.fail_reads = True
    with pytest.raises(RuntimeError):
        save(account="bob")
    fake_keyring.fail_reads = False
    assert ss.get_all_token_identifiers() == [identifier]

def test_failed_list_write_rolls_back_new_token(unlocked, fake_keyring, monkeypatch):
    real_set = fake_keyring.set_password
    def failing_set(service, username, password):
        if username.startswith(ss.ACCOUNTS_LIST_KEY):
            raise OSError("simulated list write failure")
        real_set(service, username, password)
    monkeypatch.setattr(fake_keyring, "set_password", failing_set)
    with pytest.raises(OSError):
        save()
    assert fake_keyring.entries(ss.SERVICE_NAME) == {}

@pytest.mark.parametrize("secret", ["JBSWY3DPEHPK3PXP", "jbsw y3dp ehpk 3pxp", "A" * 26, "A" * 32 + "======"])
def test_valid_secrets(secret):
    assert ss.normalize_secret_key(secret) == secret.replace(" ", "").upper().rstrip("=")

@pytest.mark.parametrize("secret", ["SHORT", "JBSWY3DPEHPK3PX1", "A" * 17, "A" * 19])
def test_invalid_secrets(secret):
    with pytest.raises(ValueError):
        ss.normalize_secret_key(secret)

def test_invalid_code_settings_rejected(unlocked):
    with pytest.raises(ValueError):
        save(digits=5)
    with pytest.raises(ValueError):
        save(algorithm="MD5")

def write_legacy_token(fake_keyring, identifier, **overrides):
    data = {"account_name": "legacy@example.com", "issuer_name": "Legacy", "secret_key": SECRET + "====",
            "type": "TOTP", "recovery_codes": "old-code"}
    data.update(overrides)
    fake_keyring.store[(ss.SERVICE_NAME, identifier)] = json.dumps(data)

def test_migration_encrypts_plaintext_tokens(unlocked, fake_keyring):
    ss.set_data_keys(unlocked._replace(migrated=False))
    write_legacy_token(fake_keyring, "legacy_legacy@example.com")
    fake_keyring.store[(ss.SERVICE_NAME, ss.ACCOUNTS_LIST_KEY)] = json.dumps(["legacy_legacy@example.com"])
    encrypted_id = save()

    assert ss.reencrypt_outdated_tokens() == 1

    identifiers = ss.get_all_token_identifiers()
    assert len(identifiers) == 2 and identifiers[1] == encrypted_id
    token = ss.get_token_secret(identifiers[0])
    assert (token["account_name"], token["recovery_codes"], token["digits"]) == ("legacy@example.com", "old-code", 6)
    stored = "".join(fake_keyring.entries(ss.SERVICE_NAME).values())
    assert "old-code" not in stored and "legacy_legacy@example.com" not in fake_keyring.entries(ss.SERVICE_NAME)
    assert ss.reencrypt_outdated_tokens() == 0

def test_migration_keeps_an_unreadable_token_named_like_part_of_another(unlocked, fake_keyring):
    ss.set_data_keys(unlocked._replace(migrated=False))
    write_legacy_token(fake_keyring, "bank_alice")
    fake_keyring.store[(ss.SERVICE_NAME, "bank_alice#1")] = "{damaged"
    fake_keyring.store[(ss.SERVICE_NAME, "bank_alice#2")] = "left by an interrupted write"
    fake_keyring.store[(ss.SERVICE_NAME, ss.ACCOUNTS_LIST_KEY)] = json.dumps(["bank_alice", "bank_alice#1"])

    assert ss.reencrypt_outdated_tokens() == 1

    assert "bank_alice#1" in ss.get_all_token_identifiers()
    entries = fake_keyring.entries(ss.SERVICE_NAME)
    assert entries["bank_alice#1"] == "{damaged"
    assert "bank_alice" not in entries

def test_interrupted_migration_loses_nothing(unlocked, fake_keyring, monkeypatch):
    ss.set_data_keys(unlocked._replace(migrated=False))
    write_legacy_token(fake_keyring, "legacy_one")
    fake_keyring.store[(ss.SERVICE_NAME, ss.ACCOUNTS_LIST_KEY)] = json.dumps(["legacy_one"])
    real_set = fake_keyring.set_password
    def failing_set(service, username, password):
        if username == ss.ACCOUNTS_LIST_KEY:
            raise OSError("simulated crash")
        real_set(service, username, password)
    monkeypatch.setattr(fake_keyring, "set_password", failing_set)
    with pytest.raises(OSError):
        ss.reencrypt_outdated_tokens()

    monkeypatch.setattr(fake_keyring, "set_password", real_set)
    assert ss.get_all_token_identifiers() == ["legacy_one"]
    assert ss.get_token_secret("legacy_one")["account_name"] == "legacy@example.com"
    assert ss.reencrypt_outdated_tokens() == 1
    assert len(ss.get_all_token_data()) == 1

def test_plaintext_rejected_after_migration(unlocked, fake_keyring):
    write_legacy_token(fake_keyring, "planted")
    fake_keyring.store[(ss.SERVICE_NAME, ss.ACCOUNTS_LIST_KEY)] = json.dumps(["planted"])
    assert unlocked.migrated is True
    assert ss.get_token_secret("planted") is None
    assert ss.get_all_token_data() == []
    assert ss.reencrypt_outdated_tokens() == 0
    assert json.loads(fake_keyring.store[(ss.SERVICE_NAME, "planted")])["secret_key"] == SECRET + "===="

def test_non_string_token_fields_rejected(unlocked):
    with pytest.raises(ValueError, match="must be text"):
        save(account=["alice"], issuer="GitHub")
    with pytest.raises(ValueError, match="must be text"):
        ss.check_token_fields("alice", "GitHub", SECRET, ["code"])
    assert ss.get_all_token_data() == []

def test_save_auto_lock_setting_raises(fake_keyring, monkeypatch):
    def boom(service, username, password):
        raise OSError("simulated save failure")
    monkeypatch.setattr(fake_keyring, "set_password", boom)
    with pytest.raises(OSError, match="simulated save failure"):
        ss.save_auto_lock_setting(60)

@pytest.mark.parametrize("stored, expected", [("0", 0), ("60", 60), ("3600", 3600), ("-5", ss.DEFAULT_AUTO_LOCK_SECONDS),
                                              (str(10 ** 12), ss.DEFAULT_AUTO_LOCK_SECONDS), ("abc", ss.DEFAULT_AUTO_LOCK_SECONDS)])
def test_auto_lock_setting_out_of_range_uses_default(fake_keyring, stored, expected):
    fake_keyring.store[(ss.SERVICE_NAME, ss.AUTO_LOCK_SETTING_KEY)] = stored
    assert ss.get_auto_lock_setting() == expected

class SimulatedCrash(BaseException):
    """Stands in for the process being killed: normal error handling doesn't run."""

def crash_on(monkeypatch, fake_keyring, method, should_crash):
    """Makes a keyring method crash on the first call should_crash accepts. Returns a function that undoes it."""
    real = getattr(fake_keyring, method)
    def crashing(service, username, *args):
        if should_crash(username):
            raise SimulatedCrash()
        return real(service, username, *args)
    monkeypatch.setattr(fake_keyring, method, crashing)
    return lambda: monkeypatch.setattr(fake_keyring, method, real)

def crash_on_nth_write(monkeypatch, fake_keyring, count):
    writes = []
    def should_crash(username):
        writes.append(username)
        return len(writes) == count
    return crash_on(monkeypatch, fake_keyring, "set_password", should_crash)

@pytest.mark.parametrize("write_number", [1, 2, 3])
def test_interrupted_edit_of_a_long_token_keeps_the_old_version(unlocked, fake_keyring, monkeypatch, write_number):
    identifier = save(recovery_codes="old " * 700)
    for _ in range(2): # Edits alternate between two sets of parts, so interrupt one of each
        restore = crash_on_nth_write(monkeypatch, fake_keyring, write_number)
        with pytest.raises(SimulatedCrash):
            save(identifier=identifier, recovery_codes="new " * 700)
        restore()
        assert ss.get_token_secret(identifier)["recovery_codes"] == "old " * 700
        save(identifier=identifier, recovery_codes="old " * 700)

@pytest.mark.parametrize("write_number", [2, 3])
def test_interrupted_update_of_a_long_token_list_keeps_every_token(unlocked, fake_keyring, monkeypatch, write_number):
    identifiers = [save(account=f"user{i}") for i in range(56)]
    assert ss._stored_chunk_count(ss.ACCOUNTS_LIST_KEY) > 1
    restore = crash_on_nth_write(monkeypatch, fake_keyring, write_number)
    with pytest.raises(SimulatedCrash):
        ss._write_value(ss.ACCOUNTS_LIST_KEY, identifiers[1:])
    restore()
    assert ss.get_all_token_identifiers() == identifiers
    assert len(ss.get_all_token_data()) == 56

def test_failed_write_of_a_long_value_leaves_no_parts_behind(unlocked, fake_keyring, monkeypatch):
    identifier = save(recovery_codes="old " * 700)
    before = dict(fake_keyring.store)
    real_set = fake_keyring.set_password
    def failing_set(service, username, password):
        if username == identifier:
            raise OSError("simulated write failure")
        real_set(service, username, password)
    monkeypatch.setattr(fake_keyring, "set_password", failing_set)
    with pytest.raises(OSError):
        save(identifier=identifier, recovery_codes="new " * 700)
    assert fake_keyring.store == before

def test_long_values_from_earlier_versions_still_open(unlocked, fake_keyring):
    """Earlier versions always stored the parts as key#1, key#2, ..."""
    text = json.dumps(["x" * 32 for _ in range(60)])
    parts = [text[i:i + 1000] for i in range(0, len(text), 1000)]
    for index, part in enumerate(parts, start=1):
        fake_keyring.store[(ss.SERVICE_NAME, f"old_value#{index}")] = part
    fake_keyring.store[(ss.SERVICE_NAME, "old_value")] = json.dumps({"__chunks__": len(parts)})
    assert ss._read_value("old_value") == ["x" * 32] * 60

    ss._write_value("old_value", ["y" * 32] * 60)
    assert ss._read_value("old_value") == ["y" * 32] * 60
    assert len(fake_keyring.entries(ss.SERVICE_NAME)) == len(parts) + 1 # The old parts are gone
    ss._delete_value("old_value")
    assert fake_keyring.entries(ss.SERVICE_NAME) == {}

def test_tokens_that_could_not_be_read_are_counted(unlocked, fake_keyring):
    save(account="alice")
    broken = save(account="bob")
    assert ss.count_unreadable_tokens(ss.get_all_token_data()) == 0
    fake_keyring.store[(ss.SERVICE_NAME, broken)] = "damaged"
    assert ss.count_unreadable_tokens(ss.get_all_token_data()) == 1

def test_error_after_a_long_value_was_stored_does_not_delete_its_parts(unlocked, fake_keyring, monkeypatch):
    identifier = save(recovery_codes="old " * 700)
    real_set = fake_keyring.set_password
    def late_error(service, username, password):
        real_set(service, username, password)
        if username == identifier:
            raise OSError("simulated timeout after storing")
    monkeypatch.setattr(fake_keyring, "set_password", late_error)
    with pytest.raises(OSError):
        save(identifier=identifier, recovery_codes="new " * 700)
    assert ss.get_token_secret(identifier)["recovery_codes"] == "new " * 700

@pytest.mark.parametrize("setting", [{"algorithm": "SHA-256"}, {"digits": 5}, {"period": 0}, {"period": "30"}])
def test_token_with_unusable_code_settings_counts_as_unreadable(unlocked, setting):
    good, damaged = save(account="alice"), save(account="bob")
    data = {"account_name": "bob", "issuer_name": "GitHub", "secret_key": SECRET, **setting}
    ss._write_value(damaged, ss._encrypt_token(damaged, data))
    tokens = ss.get_all_token_data()
    assert [token["identifier"] for token in tokens] == [good]
    assert ss.count_unreadable_tokens(tokens) == 1


@pytest.mark.parametrize("failing", [False, True])
def test_token_is_kept_when_only_the_cleanup_after_saving_fails(unlocked, fake_keyring, monkeypatch, failing):
    for i in range(40):
        save(account=f"user{i}")
    assert ss._stored_chunk_count(ss.ACCOUNTS_LIST_KEY) > 0
    real_delete = fake_keyring.delete_password
    def failing_delete(service, username):
        if failing and "#" in username:
            raise OSError("simulated delete failure")
        real_delete(service, username)
    monkeypatch.setattr(fake_keyring, "delete_password", failing_delete)
    for account in ("new", "newer"):
        assert ss.get_token_secret(save(account=account))["account_name"] == account
    assert len(ss.get_all_token_data()) == len(ss.get_all_token_identifiers()) == 42

def test_token_is_not_removed_if_the_list_was_saved_despite_an_error(unlocked, fake_keyring, monkeypatch):
    real_set = fake_keyring.set_password
    def late_error(service, username, password):
        real_set(service, username, password)
        if username == ss.ACCOUNTS_LIST_KEY:
            raise OSError("simulated late error")
    monkeypatch.setattr(fake_keyring, "set_password", late_error)
    with pytest.raises(OSError):
        save()
    monkeypatch.setattr(fake_keyring, "set_password", real_set)
    assert len(ss.get_all_token_data()) == len(ss.get_all_token_identifiers()) == 1


@pytest.mark.parametrize("error", [SimulatedCrash, OSError])
def test_delete_interrupted_at_any_step_never_leaves_a_missing_token_listed(unlocked, fake_keyring, monkeypatch, error):
    for i in range(30):
        identifier = save(account=f"user{i}", recovery_codes="code " * 300)
    start = dict(fake_keyring.store)
    step = 0
    while True:
        step += 1
        fake_keyring.store.clear()
        fake_keyring.store.update(start)
        calls = []
        real_set, real_delete = fake_keyring.set_password, fake_keyring.delete_password
        def interrupt(method):
            def call(*args):
                calls.append(args)
                if len(calls) == step:
                    raise error()
                return method(*args)
            return call
        monkeypatch.setattr(fake_keyring, "set_password", interrupt(real_set))
        monkeypatch.setattr(fake_keyring, "delete_password", interrupt(real_delete))
        try:
            ss.delete_token_secret(identifier)
        except BaseException as e:
            assert isinstance(e, (SimulatedCrash, OSError, RuntimeError))
        monkeypatch.setattr(fake_keyring, "set_password", real_set)
        monkeypatch.setattr(fake_keyring, "delete_password", real_delete)
        tokens = ss.get_all_token_data()
        assert len(tokens) in (29, 30) and ss.count_unreadable_tokens(tokens) == 0
        app_lock.unlock("correct horse") # Finishes deleting it if it's no longer listed
        assert {name.split("#")[0] for name in fake_keyring.entries(ss.SERVICE_NAME)} == {
            ss.ACCOUNTS_LIST_KEY, *ss.get_all_token_identifiers()}
        if len(calls) < step:
            break
    assert len(tokens) == 29

def test_unreadable_tokens_can_be_removed(unlocked, fake_keyring):
    good, damaged, missing = save(account="good"), save(account="damaged"), save(account="missing")
    fake_keyring.store[(ss.SERVICE_NAME, damaged)] = "damaged"
    del fake_keyring.store[(ss.SERVICE_NAME, missing)]
    assert ss.unreadable_identifiers() == [damaged, missing]
    ss.delete_unreadable_tokens([good, damaged, missing]) # One that can be read is never deleted
    assert ss.get_all_token_identifiers() == [good]
    assert set(fake_keyring.entries(ss.SERVICE_NAME)) == {good, ss.ACCOUNTS_LIST_KEY}

def test_failed_keyring_read_does_not_make_tokens_removable(unlocked, fake_keyring, monkeypatch):
    identifier = save()
    real_get = fake_keyring.get_password
    def failing_get(service, username):
        if username == identifier:
            raise OSError("simulated read failure")
        return real_get(service, username)
    monkeypatch.setattr(fake_keyring, "get_password", failing_get)
    assert ss.get_token_secret(identifier) is None
    with pytest.raises(OSError):
        ss.delete_unreadable_tokens([identifier])
    monkeypatch.setattr(fake_keyring, "get_password", real_get)
    assert ss.get_token_secret(identifier) is not None

def test_short_secret_from_an_earlier_version_can_be_kept_but_not_added(unlocked):
    with pytest.raises(ValueError, match="at least 16"):
        ss.save_token_secret("a", "b", "JBSWY3DP")
    identifier = ss.save_token_secret("a", "b", "JBSWY3DP", allow_short_secret=True)
    ss.save_token_secret("renamed", "b", "jbsw y3dp", identifier=identifier)
    assert ss.get_token_secret(identifier)["account_name"] == "renamed"
    with pytest.raises(ValueError, match="at least 16"):
        ss.save_token_secret("a", "b", "MFRGGZDF", identifier=identifier)
    for invalid in ("", "=", "JBSWY3D1"):
        with pytest.raises(ValueError):
            ss.save_token_secret("a", "b", invalid, allow_short_secret=True)
