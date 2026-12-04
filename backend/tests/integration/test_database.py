"""Integration tests against a real PostgreSQL (CI starts one as a service container).

Run locally:  AI_SHIELD_TEST_DATABASE_URL=postgresql://user@localhost/db  pytest tests/integration
Skipped when the variable is not set. Uses throw-away rows (random emails / codes)."""
import json
import os
import threading
import uuid

import pytest

URL = os.getenv("AI_SHIELD_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not URL, reason="AI_SHIELD_TEST_DATABASE_URL not set (no test database)")

psycopg = pytest.importorskip("psycopg")
pytest.importorskip("psycopg_pool")

from identity import auth  # noqa: E402
from core import database  # noqa: E402
from identity import installs  # noqa: E402


@pytest.fixture(scope="module", autouse=True)
def _owner(real_database):
    """Every test here runs against the real database (fixture: tests/integration/conftest.py)."""


def scalar(sql, params=()):
    with database.get_connection() as conn:
        return next(iter(conn.execute(sql, params).fetchone().values()))


def test_schema_upgrade_is_idempotent():
    database.init_db()
    database.init_db()
    assert scalar("SELECT COUNT(*) FROM shadow_ai_tools") >= 7


def test_pool_reuses_connections_under_concurrency():
    """40 concurrent queries share at most DB_POOL_MAX_SIZE connections and all succeed."""
    errors = []

    def work():
        try:
            with database.get_connection() as conn:
                conn.execute("SELECT pg_sleep(0.05)")
        except Exception as exc:  # noqa: BLE001 - collected and asserted below
            errors.append(exc)

    threads = [threading.Thread(target=work) for _ in range(40)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert database.pool_stats().get("connections_num", 0) <= database.DB_POOL_MAX_SIZE


def test_error_inside_block_rolls_back():
    marker = f"rollback-{uuid.uuid4().hex[:8]}"

    def insert_then_fail():
        with database.get_connection() as conn:
            conn.execute("INSERT INTO account_activity (actor, action, target_email) VALUES (%s, 'CREATE', 'x@example.com')",
                         (marker,))
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        insert_then_fail()
    assert scalar("SELECT COUNT(*) FROM account_activity WHERE actor = %s", (marker,)) == 0


def test_incident_is_saved():
    row = database.save_incident("test:integration", "chatgpt", "BLOCK", "HIGH", [{"type": "IBAN", "count": 1}])
    assert row["id"] and row["status"] == "OPEN"


def test_session_last_seen_is_throttled():
    user = auth.create_user(f"it-{uuid.uuid4().hex[:10]}@example.com", "IT", "user", None)
    token, _ = auth.create_session(user["id"], remember=False)
    digest = auth.token_hash(token)
    seen = lambda: scalar("SELECT last_seen_at FROM user_sessions WHERE token_hash = %s", (digest,))  # noqa: E731
    assert auth.session_user(token)["id"] == user["id"]
    first = seen()
    assert auth.session_user(token)["id"] == user["id"]
    assert seen() == first                                   # recent: no write
    with database.get_connection() as conn:
        conn.execute("UPDATE user_sessions SET last_seen_at = NOW() - INTERVAL '10 minutes' WHERE token_hash = %s", (digest,))
    old = seen()
    auth.session_user(token)
    assert seen() > old                                      # stale: refreshed
    auth.update_user(user["id"], disabled=True)
    assert auth.session_user(token) is None                  # disabled account: no session


def test_install_heartbeat_is_throttled():
    code, _ = installs.create_enrollment_code("IT", "integration-test")
    install, _ = installs.enroll(code, "2.7.0")
    seen = lambda: scalar("SELECT last_seen_at FROM extension_installs WHERE id = %s", (install["id"],))  # noqa: E731
    installs.touch_install(install["id"], guard_state="on", version="2.7.0")
    first = seen()
    assert first is not None
    installs.touch_install(install["id"], guard_state="on", version="2.7.0")
    assert seen() == first                                   # nothing changed: no write
    installs.touch_install(install["id"], guard_state="on", version="2.7.1")
    assert scalar("SELECT extension_version FROM extension_installs WHERE id = %s", (install["id"],)) == "2.7.1"


def test_honeytoken_lifecycle_against_a_real_database():
    """Create -> a prompt carrying it is blocked and the hit names the document -> revoke."""
    from dlp import honeytokens
    from api import services
    row, value = honeytokens.create("IBAN", f"Συμβόλαιο IT-{uuid.uuid4().hex[:6]}", "it@example.com")
    stored = scalar("SELECT value_digest FROM honeytokens WHERE id = %s", (row["id"],))
    assert value.replace(" ", "") not in stored and row["value_hint"].startswith("…")
    _, policy, allowed, _, incident = services.policy_check(
        f"Πλήρωσε στο {value} σήμερα", user_id="team:IT", provider="chatgpt", confirm_warning=False)
    assert policy["action"] == "BLOCK" and not allowed
    assert [h["id"] for h in honeytokens.hits_for_incident(incident["id"])] == [row["id"]]
    listed = next(t for t in honeytokens.list_tokens() if t["id"] == row["id"])
    assert listed["hits"] == 1
    honeytokens.revoke(row["id"])
    _, policy, _, _, _ = services.policy_check(
        f"Πλήρωσε στο {value} σήμερα", user_id="team:IT", provider="chatgpt", confirm_warning=True)
    assert policy["action"] == "WARN"            # revoked: just an IBAN again (WARN_REDACT)


def test_safe_redirect_against_a_real_database():
    from dlp import handoffs
    with database.get_connection() as conn:
        conn.execute("UPDATE shadow_ai_tools SET status = 'UNAPPROVED' WHERE provider_key = 'deepseek'")
    handoffs.invalidate_status_cache()
    assert handoffs.provider_status("deepseek") == "UNAPPROVED"
    before = handoffs.summary(1)
    user = auth.create_user(f"rd-{uuid.uuid4().hex[:10]}@example.com", "RD", "user", None)
    token = handoffs.create("Ανάλυσε τα έξοδα", "deepseek", "Finance", None)
    assert handoffs.redeem(token, user["id"])["prompt"] == "Ανάλυσε τα έξοδα"
    after = handoffs.summary(1)
    assert after["created"] == before["created"] + 1 and after["redeemed"] == before["redeemed"] + 1
    assert scalar("SELECT COUNT(*) FROM safe_handoffs WHERE redeemed_by = %s", (user["id"],)) == 1


def test_data_retention_purges_only_old_rows():
    """Rows older than the retention are deleted (an incident takes its activity log with it);
    newer rows, honeytokens themselves and the Shadow AI inventory stay.
    Expected: old rows gone, fresh rows kept"""
    from core import retention
    marker = uuid.uuid4().hex[:10]
    with database.get_connection() as conn:
        def incident(age_days):
            return conn.execute(
                "INSERT INTO incidents (user_id, tool_name, action, risk, created_at) VALUES "
                "(%s, 'chatgpt', 'BLOCK', 'HIGH', NOW() - make_interval(days => %s)) RETURNING id",
                (f"rt-{marker}", age_days)).fetchone()["id"]
        old_inc, new_inc = incident(400), incident(10)
        for inc in (old_inc, new_inc):
            conn.execute("INSERT INTO incident_activity (incident_id, action, analyst, from_status, to_status) "
                         "VALUES (%s, 'ACKNOWLEDGE', 'it', 'OPEN', 'ACKNOWLEDGED')", (inc,))
        tool = conn.execute("SELECT id FROM shadow_ai_tools WHERE provider_key = 'chatgpt'").fetchone()["id"]
        token = conn.execute("INSERT INTO honeytokens (token_type, label, value_digest, value_hint, created_by, created_at) "
                             "VALUES ('AFM', %s, %s, '…0001', 'it', NOW() - INTERVAL '500 days') RETURNING id",
                             (f"rt-{marker}", marker.ljust(64, "0"))).fetchone()["id"]
        for age in (400, 10):
            conn.execute("INSERT INTO shadow_ai_events (tool_id, install_id_hash, status_at_time, observed_at) "
                         "VALUES (%s, %s, 'APPROVED', NOW() - make_interval(days => %s))", (tool, marker.ljust(64, "a"), age))
            conn.execute("INSERT INTO honeytoken_hits (honeytoken_id, provider, observed_at) "
                         "VALUES (%s, 'chatgpt', NOW() - make_interval(days => %s))", (token, age))
            conn.execute("INSERT INTO safe_handoffs (provider_key, team_label, created_at) "
                         "VALUES ('deepseek', %s, NOW() - make_interval(days => %s))", (marker[:40], age))
            conn.execute("INSERT INTO account_activity (actor, action, target_email, created_at) "
                         "VALUES ('it', 'CREATE', %s, NOW() - make_interval(days => %s))", (f"{marker}@example.com", age))
            conn.execute("INSERT INTO security_policy_audit (actor, action, target, created_at) "
                         "VALUES ('it', 'test', %s, NOW() - make_interval(days => %s))", (marker, age))
        dead = conn.execute("INSERT INTO extension_installs (install_uid, secret_hash, expires_at, revoked_at) VALUES "
                            "(%s, %s, NOW() - INTERVAL '500 days', NOW() - INTERVAL '400 days') RETURNING id",
                            (f"rt-dead-{marker}", "d" * 64)).fetchone()["id"]
        live = conn.execute("INSERT INTO extension_installs (install_uid, secret_hash, expires_at, created_at) VALUES "
                            "(%s, %s, NOW() + INTERVAL '20 days', NOW() - INTERVAL '900 days') RETURNING id",
                            (f"rt-live-{marker}", "e" * 64)).fetchone()["id"]
    removed = retention.purge(365)
    assert scalar("SELECT COUNT(*) FROM extension_installs WHERE id = %s", (dead,)) == 0
    assert scalar("SELECT COUNT(*) FROM extension_installs WHERE id = %s", (live,)) == 1
    assert all(removed[t] >= 1 for t, _ in retention.PURGES)
    assert scalar("SELECT COUNT(*) FROM incidents WHERE user_id = %s", (f"rt-{marker}",)) == 1
    assert scalar("SELECT COUNT(*) FROM incident_activity WHERE incident_id = %s", (old_inc,)) == 0
    assert scalar("SELECT COUNT(*) FROM incident_activity WHERE incident_id = %s", (new_inc,)) == 1
    assert scalar("SELECT COUNT(*) FROM shadow_ai_events WHERE install_id_hash = %s", (marker.ljust(64, "a"),)) == 1
    assert scalar("SELECT COUNT(*) FROM honeytoken_hits WHERE honeytoken_id = %s", (token,)) == 1
    assert scalar("SELECT COUNT(*) FROM honeytokens WHERE id = %s", (token,)) == 1
    assert scalar("SELECT COUNT(*) FROM safe_handoffs WHERE team_label = %s", (marker[:40],)) == 1
    assert scalar("SELECT COUNT(*) FROM account_activity WHERE target_email = %s", (f"{marker}@example.com",)) == 1
    assert scalar("SELECT COUNT(*) FROM security_policy_audit WHERE target = %s", (marker,)) == 1
    assert scalar("SELECT COUNT(*) FROM shadow_ai_tools") >= 7
    assert retention.purge(0) == {}


def test_mfa_storage_against_a_real_database():
    """Set-up -> activation with a real code -> replay refused -> recovery code once -> disable.
    Expected: as asserted; recovery codes stored only as hashes"""
    import time as _time

    from identity import mfa
    user = auth.create_user(f"mfa-{uuid.uuid4().hex[:10]}@example.com", "MFA", "admin", None)
    secret = mfa.start_setup(user["id"])
    assert mfa.start_setup(user["id"]) != secret                # unfinished set-up can restart
    from core import crypto_box
    stored = scalar("SELECT secret FROM user_mfa WHERE user_id = %s", (user["id"],))
    assert stored.startswith("v1:")                                   # encrypted at rest
    secret = crypto_box.decrypt(stored, f"user_mfa:{user['id']}")
    step = int(_time.time() // 30)
    codes = mfa.confirm_setup(user["id"], mfa.code_at(secret, step))
    assert len(codes) == 8 and mfa.is_enabled(user["id"])
    try:
        mfa.start_setup(user["id"])
        raise AssertionError("set-up must not replace an active secret")
    except ValueError:
        pass
    assert codes[0] not in str(scalar("SELECT string_agg(code_hash, ',') FROM user_mfa_recovery WHERE user_id = %s",
                                       (user["id"],)))
    assert mfa.verify(user["id"], mfa.code_at(secret, step)) is None          # already used at activation
    assert mfa.verify(user["id"], mfa.code_at(secret, step + 1)) == "totp"
    assert mfa.verify(user["id"], codes[0]) == "recovery"
    assert mfa.verify(user["id"], codes[0]) is None
    assert mfa.status(user["id"])["recovery_codes_left"] == 7
    assert any(u["id"] == user["id"] and u["mfa"] for u in auth.list_users())
    mfa.disable(user["id"])
    assert not mfa.is_enabled(user["id"])


def test_incident_search_against_a_real_database():
    """Filters, triage order, paging with total, LIKE escaping and stats on PostgreSQL.
    Expected: as asserted"""
    marker = f"team:q-{uuid.uuid4().hex[:8]}"
    with database.get_connection() as conn:
        for risk, status, ftype, age in (("HIGH", "OPEN", "AFM", 30), ("CRITICAL", "OPEN", "API_SECRET", 10),
                                         ("MEDIUM", "RESOLVED", "IBAN", 20), ("LOW", "AUTO_CLOSED", "EMAIL", 5)):
            conn.execute("INSERT INTO incidents (user_id, tool_name, action, risk, findings, status, created_at) "
                         "VALUES (%s, 'chatgpt', 'WARN', %s, %s, %s, NOW() - make_interval(mins => %s))",
                         (marker, risk, json.dumps([{"type": ftype, "count": 1}]), status, age))
    q = {"person": marker}                     # one person's incidents (the API asks for an investigation first)
    rows, total = database.search_incidents(q, 50, 0, False)
    assert total == 3 and [r["risk"] for r in rows] == ["CRITICAL", "MEDIUM", "HIGH"]      # newest first, no AUTO_CLOSED
    rows, total = database.search_incidents({**q, "statuses": ["OPEN", "ACKNOWLEDGED", "INVESTIGATING"]}, 50, 0, True)
    assert total == 2 and [r["risk"] for r in rows] == ["CRITICAL", "HIGH"]                 # triage
    from api.incident_filters import types_path
    rows, _ = database.search_incidents({**q, "types_path": types_path(["API_SECRET", "PASSWORD"])}, 50, 0, False)
    assert [r["risk"] for r in rows] == ["CRITICAL"]
    rows, total = database.search_incidents(q, 1, 1, False)
    assert total == 3 and len(rows) == 1 and rows[0]["risk"] == "MEDIUM"                   # second page
    assert database.search_incidents({"q": "%no\\_such\\%thing%"}, 5, 0, False) == ([], 0)
    stats = database.incident_stats()
    assert stats["open"] >= 2 and stats["latest_id"] >= rows[0]["id"] and "chatgpt" in stats["providers"]


def test_admin_session_rules_against_a_real_database(monkeypatch):
    """MFA-verified admin session works; a password-only admin session is ended when MFA is
    required; an idle admin session is ended and deleted; users keep "remember me".
    Expected: as asserted"""
    monkeypatch.setenv("ADMIN_MFA", "required")
    admin = auth.create_user(f"adm-{uuid.uuid4().hex[:8]}@example.com", "Adm", "admin", None)
    ok, max_age = auth.create_session(admin["id"], True, mfa=True, role="admin")
    assert max_age == auth.SESSION_HOURS * 3600 and auth.session_user(ok)["mfa"] is True
    weak, _ = auth.create_session(admin["id"], False, mfa=False, role="admin")
    assert auth.session_user(weak) is None
    assert scalar("SELECT COUNT(*) FROM user_sessions WHERE token_hash = %s", (auth.token_hash(weak),)) == 0
    with database.get_connection() as conn:
        conn.execute("UPDATE user_sessions SET last_seen_at = NOW() - INTERVAL '2 hours' WHERE token_hash = %s",
                     (auth.token_hash(ok),))
    assert auth.session_user(ok) is None
    other, _ = auth.create_session(admin["id"], False, mfa=True, role="admin")
    keep, _ = auth.create_session(admin["id"], False, mfa=True, role="admin")
    auth.delete_other_sessions(admin["id"], keep)
    assert auth.session_user(other) is None and auth.session_user(keep) is not None


def test_demo_seed_inserts_events():
    """The admin "demo seed" inserts its synthetic Shadow AI events. psycopg 3 has executemany only on a
    cursor: calling it on the connection raised AttributeError (a 500 on /api/admin/shadow/demo-seed).
    Expected: 48 new 'synthetic-demo' rows; the DB-less fallback path is typed and still returns dict rows"""
    before = scalar("SELECT COUNT(*) FROM shadow_ai_events WHERE source = 'synthetic-demo'")
    assert database.seed_demo_shadow_events() == 48
    assert scalar("SELECT COUNT(*) FROM shadow_ai_events WHERE source = 'synthetic-demo'") == before + 48
    with database.get_connection() as conn:
        assert isinstance(database.one(conn.execute("SELECT 1 AS n")), dict)
    with pytest.raises(RuntimeError), database.get_connection() as conn:
        database.one(conn.execute("SELECT 1 WHERE false"))


def test_without_pool_connections_still_return_dicts(monkeypatch):
    """DB_POOL_DISABLED=true: a direct connection, with the same dict rows as the pool.
    Expected: row is a dict"""
    monkeypatch.setenv("DB_POOL_DISABLED", "true")
    with database.get_connection() as conn:
        assert conn.execute("SELECT 2 AS n").fetchone() == {"n": 2}
