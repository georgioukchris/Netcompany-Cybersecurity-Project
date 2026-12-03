"""Encryption at rest (crypto_box.py) and its use for TOTP secrets (mfa.py)."""
import time

import pytest

from core import crypto_box
from identity import mfa
from security.helpers import each


def test_round_trip_and_ciphertext_is_not_the_secret():
    sealed = crypto_box.encrypt("JBSWY3DPEHPK3PXP", "user_mfa:1")
    assert sealed.startswith("v1:") and "JBSWY3DPEHPK3PXP" not in sealed
    assert crypto_box.decrypt(sealed, "user_mfa:1") == "JBSWY3DPEHPK3PXP"
    assert crypto_box.encrypt("x", "a") != crypto_box.encrypt("x", "a")          # random nonce


def test_a_value_moved_to_another_row_or_tampered_does_not_decrypt():
    """Associated data binds the ciphertext to its row; GCM detects any change.
    Expected: DecryptError for another row and for a flipped byte"""
    sealed = crypto_box.encrypt("JBSWY3DPEHPK3PXP", "user_mfa:1")
    with pytest.raises(crypto_box.DecryptError):
        crypto_box.decrypt(sealed, "user_mfa:2")
    flipped = sealed[:-2] + ("A" if sealed[-2] != "A" else "B") + sealed[-1]
    with pytest.raises(crypto_box.DecryptError):
        crypto_box.decrypt(flipped, "user_mfa:1")


def test_key_rotation_and_legacy_plaintext(monkeypatch):
    """Old-key values are still read and flagged for rewrite; plaintext from before 2.6.0 too.
    Expected: decrypt works, needs_rewrite True; after rewrite False"""
    old = crypto_box.encrypt("SECRET", "user_mfa:7")
    monkeypatch.setenv("DATA_ENCRYPTION_KEY_OLD", "test-only-key-not-for-production-0123456789")
    monkeypatch.setenv("DATA_ENCRYPTION_KEY", "a-brand-new-test-key-9876543210-zyxwvut")
    assert crypto_box.decrypt(old, "user_mfa:7") == "SECRET" and crypto_box.needs_rewrite(old, "user_mfa:7")
    assert not crypto_box.needs_rewrite(crypto_box.encrypt("SECRET", "user_mfa:7"), "user_mfa:7")
    assert crypto_box.decrypt("PLAINSECRET", "user_mfa:7") == "PLAINSECRET"
    assert crypto_box.needs_rewrite("PLAINSECRET", "user_mfa:7")
    monkeypatch.delenv("DATA_ENCRYPTION_KEY_OLD")
    with pytest.raises(crypto_box.DecryptError):
        crypto_box.decrypt(old, "user_mfa:7")


def test_missing_key_never_falls_back_to_plaintext(monkeypatch):
    monkeypatch.delenv("DATA_ENCRYPTION_KEY")
    with pytest.raises(RuntimeError):
        crypto_box.encrypt("SECRET", "user_mfa:1")


class Conn:
    def __init__(self, store): self.store, self.sql = store, []
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def execute(self, sql, params=()):
        self.sql.append((sql, params))
        if sql.lstrip().startswith("INSERT INTO user_mfa"):
            self.store["secret"] = params[1]
            return type("R", (), {"fetchone": staticmethod(lambda: {"user_id": params[0]})})()
        return type("R", (), {"fetchone": staticmethod(lambda: None), "fetchall": staticmethod(list)})()


def test_mfa_secret_is_stored_encrypted(monkeypatch):
    """What reaches the database is ciphertext bound to the user; the app returns the plain key once.
    Expected: stored value != secret, decrypts to it only for that user"""
    store = {}
    monkeypatch.setattr(mfa, "get_connection", lambda: Conn(store))
    secret = mfa.start_setup(42)
    assert store["secret"] != secret and store["secret"].startswith("v1:")
    assert crypto_box.decrypt(store["secret"], "user_mfa:42") == secret


def test_damaged_value_is_a_decrypt_error():
    """A damaged stored value is reported as DecryptError (not a crash with another error type),
    and counts as 'needs rewrite'.
    Expected: DecryptError; needs_rewrite True"""
    def check(value):
        with pytest.raises(crypto_box.DecryptError):
            crypto_box.decrypt(value, "user_mfa:1")
        assert crypto_box.needs_rewrite(value, "user_mfa:1")
    each(["v1:!!!not-base64!!!", "v1:", "v1:AAAA"], check)


class Rows(Conn):
    def __init__(self, rows):
        super().__init__({})
        self.rows = rows

    def execute(self, sql, params=()):
        self.sql.append((sql, params))
        if sql.startswith("SELECT user_id, secret FROM user_mfa"):
            return type("R", (), {"fetchall": staticmethod(lambda: self.rows)})()
        return type("R", (), {"fetchone": staticmethod(lambda: None)})()


def test_unreadable_mfa_secret_does_not_stop_start_up(monkeypatch):
    """Start-up re-encryption skips (and reports) a secret no key can open, instead of failing the
    whole service; the readable legacy secret next to it is still re-encrypted.
    Expected: 1 rewritten, an mfa_secret_unreadable event for user 2"""
    events = []
    monkeypatch.setattr(mfa.security_log, "event", lambda name, **f: events.append((name, f)))
    lost = crypto_box.encrypt("SECRET", "user_mfa:2")
    monkeypatch.setenv("DATA_ENCRYPTION_KEY", "another-key-the-old-one-is-lost-0123456789")
    conn = Rows([{"user_id": 1, "secret": "PLAINLEGACY"}, {"user_id": 2, "secret": lost}])
    monkeypatch.setattr(mfa, "get_connection", lambda: conn)
    assert mfa.reencrypt_all() == 1
    assert events == [("mfa_secret_unreadable", {"user_id": 2})]
    assert any(sql.startswith("UPDATE user_mfa SET secret") and params[1] == 1 for sql, params in conn.sql)


def test_unreadable_mfa_secret_rejects_totp_but_keeps_recovery_codes(monkeypatch):
    """Sign-in with a secret no key opens: TOTP never matches (no 500), a recovery code still works.
    Expected: None for a TOTP code, 'recovery' for a valid recovery code"""
    monkeypatch.setattr(mfa.security_log, "event", lambda *a, **k: None)
    lost = crypto_box.encrypt("JBSWY3DPEHPK3PXP", "user_mfa:3")
    monkeypatch.setenv("DATA_ENCRYPTION_KEY", "another-key-the-old-one-is-lost-0123456789")

    class Verify(Conn):
        def execute(self, sql, params=()):
            if sql.startswith("SELECT secret, last_step"):
                return type("R", (), {"fetchone": staticmethod(lambda: {"secret": lost, "last_step": -1})})()
            used = sql.lstrip().startswith("UPDATE user_mfa_recovery") and params[1] == mfa._code_hash("good-code")
            return type("R", (), {"fetchone": staticmethod(lambda: {"id": 1} if used else None)})()

    monkeypatch.setattr(mfa, "get_connection", lambda: Verify({}))
    assert mfa.verify(3, mfa.code_at("JBSWY3DPEHPK3PXP", int(time.time()) // 30)) is None
    assert mfa.verify(3, "good-code") == "recovery"
