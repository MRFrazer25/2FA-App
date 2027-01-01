import base64
import json
import os
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from core import backup, secure_storage as ss

SECRET = "JBSWY3DPEHPK3PXP"
TOKEN = {"account_name": "alice@example.com", "issuer_name": "GitHub", "secret_key": SECRET,
         "recovery_codes": "code-1", "digits": 8, "period": 60, "algorithm": "SHA256"}

def test_round_trip():
    content = backup.encrypt_backup([dict(TOKEN, identifier="abc")], "backup password")
    assert SECRET not in json.dumps(content)
    assert backup.decrypt_backup(content, "backup password") == [TOKEN]

def test_wrong_password():
    content = backup.encrypt_backup([TOKEN], "backup password")
    with pytest.raises(backup.BackupPasswordError):
        backup.decrypt_backup(content, "wrong password")

def test_legacy_backup_without_iteration_count():
    tokens = [{"account_name": "a", "issuer_name": "b", "secret_key": SECRET, "type": "TOTP"}]
    salt, nonce = os.urandom(16), os.urandom(12)
    key = backup._derive_key("old password", salt, backup.LEGACY_PBKDF2_ITERATIONS)
    content = {
        "version": "1.0_encrypted",
        "salt": base64.b64encode(salt).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(AESGCM(key).encrypt(nonce, json.dumps(tokens).encode(), None)).decode(),
    }
    assert backup.decrypt_backup(content, "old password") == tokens

@pytest.mark.parametrize("content", [
    [],
    {"version": "1.1_encrypted"},
    {"version": "1.1_encrypted", "salt": "", "nonce": "", "ciphertext": "", "kdf_iterations": 10 ** 9},
    {"version": "1.1_encrypted", "salt": "", "nonce": "", "ciphertext": "", "kdf_iterations": "600000"},
])
def test_invalid_backup_files(content):
    with pytest.raises(backup.BackupFormatError):
        backup.decrypt_backup(content, "password")

def test_restore_keeps_all_fields_and_skips_duplicates(unlocked):
    tokens = [TOKEN, dict(TOKEN, secret_key="jbsw y3dp ehpk 3pxp"), {"account_name": "missing secret", "issuer_name": "X"}]
    assert backup.restore_tokens(tokens) == (1, 1, 1)
    assert backup.restore_tokens(tokens) == (0, 2, 1)

    [restored] = ss.get_all_token_data()
    for field in backup.BACKUP_FIELDS:
        assert restored[field] == TOKEN[field]

def test_restore_rejects_non_string_fields_without_aborting(unlocked):
    valid = {"account_name": "carol@example.com", "issuer_name": "GitLab", "secret_key": SECRET}
    invalid = [
        {"account_name": ["not", "text"], "issuer_name": "X", "secret_key": SECRET},
        {"account_name": "a", "issuer_name": {"name": "X"}, "secret_key": SECRET},
        {"account_name": 123, "issuer_name": "X", "secret_key": SECRET},
        {"account_name": "a", "issuer_name": "X", "secret_key": SECRET, "recovery_codes": ["a"]},
    ]
    assert backup.restore_tokens([valid, *invalid]) == (1, 0, 4)
    [restored] = ss.get_all_token_data()
    assert restored["account_name"] == "carol@example.com"

def test_restore_old_backup_defaults_code_settings(unlocked):
    assert backup.restore_tokens([{"account_name": "a", "issuer_name": "b", "secret_key": SECRET, "type": "TOTP"}]) == (1, 0, 0)
    [restored] = ss.get_all_token_data()
    assert (restored["digits"], restored["period"], restored["algorithm"], restored["recovery_codes"]) == (6, 30, "SHA1", "")

def test_failed_save_keeps_the_previous_backup_file(tmp_path, monkeypatch):
    path = tmp_path / "backup.json"
    backup.save_backup_file(str(path), backup.encrypt_backup([TOKEN], "backup password"))
    previous = path.read_bytes()
    real_dump = json.dump
    def full_disk(content, file, **kwargs):
        file.write('{"version":')
        raise OSError("No space left on device")
    monkeypatch.setattr(backup.json, "dump", full_disk)
    with pytest.raises(OSError, match="No space"):
        backup.save_backup_file(str(path), backup.encrypt_backup([], "backup password"))
    assert path.read_bytes() == previous
    assert [p.name for p in tmp_path.iterdir()] == ["backup.json"]

    monkeypatch.setattr(backup.json, "dump", real_dump)
    backup.save_backup_file(str(path), backup.encrypt_backup([TOKEN, TOKEN], "backup password"))
    assert backup.decrypt_backup(json.loads(path.read_text()), "backup password") == [TOKEN, TOKEN]

BACKUP_FILE = """{
    "version": "1.1_encrypted",
    "kdf_iterations": 600000,
    "salt": "KSAQj/AcGCCGfpRp9rO4nw==",
    "nonce": "1zrXRB8S48bhzivt",
    "ciphertext": "KDlCkRVB72WVLjTQDG7B918ZgSE4ekuVdwZqkEzDVSWMeU0giTJxJMRn7GF+/eGy+SzTDvl2niBgE8YVQBjGgcS66dFCPgLeWTP8/GemfgMwYVqGXeBFLfxG5ybsI2woVP+kwmPt0v2SCJpBLgES5UkNWFKmZetuAJak/0Mrs7CfV1ENZzbB7V0/gZcQ0fQgCMkmoqoX0nxhKpB/g7JqOuAuoQVyYbZ0fN6F1b6j47BwgDBSJkWoZlxs10io7bmx"
}"""

def test_backup_file_from_version_1_1_still_opens(unlocked):
    """Made by an earlier version with made-up account details."""
    content = json.loads(BACKUP_FILE)
    tokens = backup.decrypt_backup(content, "backup password")
    assert tokens == [TOKEN]
    assert backup.restore_tokens(tokens) == (1, 0, 0)


V1_0_0_BACKUP_FILE = """{
    "version": "1.1_encrypted",
    "kdf_iterations": 600000,
    "salt": "RAb2RmaMMyKR4ZeGTmZK9Q==",
    "nonce": "CDujkrLjbcKnoW1N",
    "ciphertext": "DmaWtYEjTQqLQQUxgRkmlV3YSKQdQ2Dyc8D9BhsamNljTH1FNZyEgCQkAsF8Wck7+1aK53WTaZHSV6KPreRl/b01ztENiKEiVKwJoSObl3dI+3t2R0wiWiJqmqETsJ+DmER0PgP7Nnj+CRcEij5ns4uBTrmN3LrOISj93TBtxT73ch2Rj/BF+jga+f03BfKSLyjdj6i0v5aWTsyu+y3793ImYMQUbpBZW+7ZIwWdJwSDg/NaxPvbIckYFn9XMmEu"
}"""

BACKUP_FILE_FROM_BEFORE_V1_0_0 = """{
    "version": "1.0_encrypted",
    "salt": "NAhlRqP0Dlr9+5t0EzZpHg==",
    "nonce": "X8lNrqsum5lcpZhy",
    "ciphertext": "HVbM1jkBIvdmhY6kA7pKQJCFKgtxsgh1+p1Mro54wnIcD14urQP+S6ACJnKPoEavYjQYY9qeHLdMl2tGjiobMlO/aNNeTzOcCQF76vNE0XMBafyEHJkR02KWaMrdsgUdXEpqNg6tpSLb8AEaSbBo1dUiQuvSy6cKLAbIUlX8p4+VttCUeb76BoYZ0O/ZfRcX+KZM/JUt3M/gKtcKd7i55gkoVsZ7YUBeeMVlypX//uPR/20sHBa2BR6E22itQ6pVelDlALrVuRdLGZc7RpO82RNt/+b+EwpU4fhlVI9m97ceyPtKqISh0UnjjGSKAV/WaF4sLy8nbAuoy/wYGPnjThRgJUc="
}"""

@pytest.mark.parametrize("file, digits, period, algorithm", [
    (V1_0_0_BACKUP_FILE, 8, 60, "SHA256"),
    (BACKUP_FILE_FROM_BEFORE_V1_0_0, 6, 30, "SHA1"), # Had no code options or iteration count
])
def test_backup_files_made_by_earlier_versions_still_restore(unlocked, file, digits, period, algorithm):
    """Saved by running those versions with made-up account details, so changed encryption settings are noticed."""
    assert backup.restore_tokens(backup.decrypt_backup(json.loads(file), "backup password")) == (1, 0, 0)
    [restored] = ss.get_all_token_data()
    assert {field: restored[field] for field in backup.BACKUP_FIELDS} == dict(TOKEN, digits=digits, period=period, algorithm=algorithm)


def test_short_secret_from_an_earlier_version_can_be_restored(unlocked):
    token = dict(TOKEN, secret_key="JBSWY3DP")
    assert backup.restore_tokens([token, dict(token, secret_key="jbsw y3dp")]) == (1, 1, 0)
    assert backup.restore_tokens([token]) == (0, 1, 0)
    assert ss.get_all_token_data()[0]["secret_key"] == "JBSWY3DP"

@pytest.mark.parametrize("difference", [{"digits": 6}, {"algorithm": "SHA1"}, {"recovery_codes": "code-2"}])
def test_tokens_that_differ_only_in_other_fields_are_both_restored_once(unlocked, difference):
    tokens = [TOKEN, dict(TOKEN, **difference), dict(TOKEN)]
    assert backup.restore_tokens(tokens) == (2, 1, 0)
    assert backup.restore_tokens(tokens) == (0, 3, 0)
    assert len(ss.get_all_token_data()) == 2

def test_restoring_an_old_backup_does_not_duplicate_an_edited_token(unlocked):
    backup.restore_tokens([TOKEN])
    [token] = ss.get_all_token_data()
    ss.save_token_secret("alice@example.com", "GitHub", SECRET, identifier=token["identifier"], recovery_codes="new codes")
    assert backup.restore_tokens([TOKEN]) == (0, 1, 0)
