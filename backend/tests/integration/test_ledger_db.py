"""The tamper-evident audit ledger against a real PostgreSQL: actions are chained in the same transaction
as the change; editing, deleting or cutting off entries is detected; checkpoints are signed; the API's
role can append but never change the ledger."""
import base64
import os

import pytest

from integration.helpers import unique_email

pytest.importorskip("psycopg")
import auth
import database
import ledger

pytestmark = pytest.mark.usefixtures("real_database")


def verify():
    with database.get_connection() as conn:
        return ledger.verify(conn)


def tamper(sql, params=()):
    with database.get_connection() as conn:          # the owner (an attacker with database access)
        conn.execute(sql, params)


def test_account_actions_are_chained_and_name_nobody():
    """Expected: the chain verifies; the entry holds a pseudonym, not the e-mail"""
    email = unique_email("ledger")
    auth.log_activity("admin@example.com", "CREATE", email)
    with database.get_connection() as conn:
        last = conn.execute("SELECT * FROM audit_ledger ORDER BY seq DESC LIMIT 1").fetchone()
    assert last["action"] == "CREATE" and last["target_ref"] == ledger.ref(email) and email not in repr(last)
    assert verify()["ok"]


def test_editing_an_entry_is_detected():
    auth.log_activity("admin@example.com", "ROLE", unique_email())
    with database.get_connection() as conn:
        seq = conn.execute("SELECT MAX(seq) AS s FROM audit_ledger").fetchone()["s"]
    tamper("UPDATE audit_ledger SET action = 'ENABLE' WHERE seq = %s", (seq,))
    result = verify()
    assert not result["ok"] and result["first_bad_seq"] == seq and "changed" in result["problem"]
    tamper("UPDATE audit_ledger SET action = 'ROLE' WHERE seq = %s", (seq,))            # put it back
    assert verify()["ok"]


def test_deleting_an_entry_is_detected():
    for _ in range(3):
        auth.log_activity("admin@example.com", "INVITE", unique_email())
    with database.get_connection() as conn:
        seq = conn.execute("SELECT MAX(seq) - 1 AS s FROM audit_ledger").fetchone()["s"]
        saved = conn.execute("SELECT * FROM audit_ledger WHERE seq = %s", (seq,)).fetchone()
    tamper("DELETE FROM audit_ledger WHERE seq = %s", (seq,))
    result = verify()
    assert not result["ok"] and result["first_bad_seq"] == seq + 1
    tamper("""INSERT INTO audit_ledger (seq, at, kind, action, actor_ref, target_ref, prev_hash, hash)
              VALUES (%(seq)s, %(at)s, %(kind)s, %(action)s, %(actor_ref)s, %(target_ref)s, %(prev_hash)s, %(hash)s)""", saved)
    assert verify()["ok"]


def test_cutting_off_the_tail_is_caught_by_a_signed_checkpoint(monkeypatch):
    """Deleting the newest entries leaves a valid-looking shorter chain; the checkpoint exposes it.
    Expected: signed checkpoint verifies; after the cut verify() fails at the checkpoint"""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    key = Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                                    serialization.NoEncryption())
    monkeypatch.setenv("LEDGER_SIGNING_KEY", base64.b64encode(key).decode())
    auth.log_activity("admin@example.com", "DISABLE", unique_email())
    with database.get_connection() as conn, conn.transaction():
        cp = ledger.checkpoint(conn)
    assert cp["signature"] and verify()["ok"] and ledger.public_key()
    with database.get_connection() as conn:
        saved = conn.execute("SELECT * FROM audit_ledger WHERE seq = %s", (cp["seq"],)).fetchone()
    tamper("DELETE FROM audit_ledger WHERE seq = %s", (cp["seq"],))
    result = verify()
    assert not result["ok"] and result["first_bad_seq"] == cp["seq"]
    tamper("""INSERT INTO audit_ledger (seq, at, kind, action, actor_ref, target_ref, prev_hash, hash)
              VALUES (%(seq)s, %(at)s, %(kind)s, %(action)s, %(actor_ref)s, %(target_ref)s, %(prev_hash)s, %(hash)s)""", saved)
    tamper("UPDATE audit_checkpoints SET signature = %s WHERE seq = %s",
           (base64.b64encode(b"x" * 64).decode(), cp["seq"]))
    assert verify()["problem"] == "a checkpoint signature is invalid"
    tamper("DELETE FROM audit_checkpoints WHERE seq = %s", (cp["seq"],))


def test_the_change_and_its_entry_commit_together(monkeypatch):
    """If writing the ledger entry fails, the account history line is not kept either.
    Expected: no account_activity row for that target"""
    target = unique_email("atomic")

    def broken(conn, *a, **k):
        raise RuntimeError("ledger down")

    monkeypatch.setattr(ledger, "record", broken)
    with pytest.raises(RuntimeError):
        auth.log_activity("admin@example.com", "CREATE", target)
    with database.get_connection() as conn:
        assert conn.execute("SELECT COUNT(*) AS n FROM account_activity WHERE target_email = %s",
                            (target,)).fetchone()["n"] == 0


@pytest.mark.skipif(not os.getenv("AI_SHIELD_TEST_APP_DATABASE_URL"), reason="no app-role database URL")
def test_the_api_role_can_append_but_never_rewrite():
    """Expected: as the API's role, INSERT works through the app; UPDATE / DELETE / TRUNCATE are refused"""
    import psycopg
    with psycopg.connect(os.environ["AI_SHIELD_TEST_APP_DATABASE_URL"], autocommit=True) as conn:
        for sql in ("UPDATE audit_ledger SET action = 'X'", "DELETE FROM audit_ledger", "TRUNCATE audit_ledger",
                    "DELETE FROM audit_checkpoints"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(sql)
