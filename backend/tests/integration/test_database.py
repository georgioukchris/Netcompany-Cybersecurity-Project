"""Integration tests against a real PostgreSQL (CI starts one as a service container).

Run locally:  AI_SHIELD_TEST_DATABASE_URL=postgresql://user@localhost/db  pytest tests/integration
Skipped when the variable is not set. Uses throw-away rows (random emails / codes)."""
import os
import threading
import uuid

import pytest

URL = os.getenv("AI_SHIELD_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not URL, reason="AI_SHIELD_TEST_DATABASE_URL not set (no test database)")

psycopg = pytest.importorskip("psycopg")
pytest.importorskip("psycopg_pool")

import auth  # noqa: E402
import database  # noqa: E402
import installs  # noqa: E402


@pytest.fixture(scope="module", autouse=True)
def real_database():
    old = database.DATABASE_URL
    database.close_pool()
    database.DATABASE_URL = URL
    database.init_db(attempts=10)
    yield
    database.close_pool()
    database.DATABASE_URL = old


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
        except Exception as exc:     # collected and asserted below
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
    with pytest.raises(RuntimeError):
        with database.get_connection() as conn:
            conn.execute("INSERT INTO account_activity (actor, action, target_email) VALUES (%s, 'CREATE', 'x@example.com')",
                         (marker,))
            raise RuntimeError("boom")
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
    install, _ = installs.enroll(code, "2.2.0")
    seen = lambda: scalar("SELECT last_seen_at FROM extension_installs WHERE id = %s", (install["id"],))  # noqa: E731
    installs.touch_install(install["id"], guard_state="on", version="2.2.0")
    first = seen()
    assert first is not None
    installs.touch_install(install["id"], guard_state="on", version="2.2.0")
    assert seen() == first                                   # nothing changed: no write
    installs.touch_install(install["id"], guard_state="on", version="2.2.1")
    assert scalar("SELECT extension_version FROM extension_installs WHERE id = %s", (install["id"],)) == "2.2.1"


def test_honeytoken_lifecycle_against_a_real_database():
    """Create -> a prompt carrying it is blocked and the hit names the document -> revoke."""
    import honeytokens
    from api import services
    row, value = honeytokens.create("IBAN", f"Συμβόλαιο IT-{uuid.uuid4().hex[:6]}", "it@example.com")
    stored = scalar("SELECT value_digest FROM honeytokens WHERE id = %s", (row["id"],))
    assert value.replace(" ", "") not in stored and row["value_hint"].startswith("…")
    scan, policy, allowed, _, incident = services.policy_check(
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
    import handoffs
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
    import retention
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
    removed = retention.purge(365)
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
