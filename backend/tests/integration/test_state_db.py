"""STATE_BACKEND=postgres against a real PostgreSQL: what several workers / containers share
(state.py, migration 0004): pending sign-ins, Safe Redirect hand-offs, rate limits, alert
de-duplication and the durable outbox."""
import threading
import uuid

import pytest

pytest.importorskip("psycopg")
from observability import alerts
from identity import auth
from core import database
from dlp import handoffs
from identity import mfa
from core import state

pytestmark = pytest.mark.usefixtures("real_database")


@pytest.fixture
def shared():
    store = state.PostgresStore()
    state.use(store)
    return store


def ns():
    return f"t{uuid.uuid4().hex[:10]}"


def test_key_value_ttl_take_update_first(shared):
    n = ns()
    shared.put(n, "a", {"x": 1}, 60)
    assert shared.get(n, "a") == {"x": 1} and shared.count(n) == 1
    assert shared.update(n, "a", lambda v: {**v, "x": v["x"] + 1}) == {"x": 2}
    assert shared.take(n, "a") == {"x": 2} and shared.take(n, "a") is None          # single use
    shared.put(n, "old", {"x": 1}, -1)                                              # already expired
    assert shared.get(n, "old") is None and shared.take(n, "old") is None
    assert shared.first(n, "once", 60) and not shared.first(n, "once", 60)


def test_rate_limit_is_shared_between_workers(shared):
    """Two limiter objects with the same name = two worker processes: they count together.
    Expected: blocked after 5 hits spread over both; clear() ends it for both"""
    a, b = auth.RateLimiter(5, 900, name=ns()), None
    b = auth.RateLimiter(5, 900, name=a.name)
    for limiter in (a, b, a, b, a):
        limiter.hit("admin@example.com|203.0.113.9")
    assert a.blocked("admin@example.com|203.0.113.9") and b.blocked("admin@example.com|203.0.113.9")
    b.clear("admin@example.com|203.0.113.9")
    assert not a.blocked("admin@example.com|203.0.113.9")


def test_pending_sign_in_survives_a_worker_change(shared):
    """A challenge created by one worker is usable by another and limited in attempts.
    Expected: found; after CHALLENGE_ATTEMPTS uses it is gone"""
    token = mfa.new_challenge(7, False, None, setup=False)
    state.use(state.PostgresStore())                     # "another worker"
    for _ in range(mfa.CHALLENGE_ATTEMPTS):
        assert mfa.get_challenge(token)["user_id"] == 7
    assert mfa.get_challenge(token) is None


def test_handoff_prompt_is_encrypted_at_rest_and_single_use(shared):
    """Expected: the state table holds ciphertext, never the prompt; redeem once"""
    token = handoffs.create("Ανάλυσε τα έξοδα Q3 της Finance", "deepseek", "Finance", None)
    with database.get_connection() as conn:
        stored = conn.execute("SELECT value::text AS v FROM state_kv WHERE ns = %s", (handoffs.HANDOFF_NS,)).fetchall()
    assert stored and all("έξοδα" not in r["v"] and "Q3" not in r["v"] for r in stored)
    user = auth.create_user(f"h-{uuid.uuid4().hex[:8]}@example.com", "H", "user", None)
    assert handoffs.redeem(token, user["id"])["prompt"] == "Ανάλυσε τα έξοδα Q3 της Finance"
    assert handoffs.redeem(token, user["id"]) is None


class Channel:
    def __init__(self, name, fail_times=0):
        self.name, self.fail_times, self.got = name, fail_times, []

    def configured(self):
        return True

    def send(self, alert):
        if self.fail_times:
            self.fail_times -= 1
            raise OSError("down")
        self.got.append(alert)


def test_alerts_go_through_the_durable_outbox(shared, monkeypatch):
    """One outbox item per channel; a failing channel is retried later without re-sending to the other.
    Expected: both items stored; webhook delivered at once; e-mail after its retry; dedup shared"""
    hook, mail = Channel("webhook"), Channel("email", fail_times=1)
    monkeypatch.setattr(alerts, "CHANNELS", [hook, mail])
    with database.get_connection() as conn:
        conn.execute("DELETE FROM state_kv WHERE ns = 'alert_dedup'")
        conn.execute("DELETE FROM state_hits WHERE ns = 'alert_rate'")
        conn.execute("UPDATE outbox SET delivered_at = NOW() WHERE delivered_at IS NULL")
    incident = 900_000 + int(uuid.uuid4().int % 99_999)
    assert alerts.notify("critical_incident", incident_id=incident, provider="chatgpt")
    assert not alerts.notify("critical_incident", incident_id=incident, provider="chatgpt")     # deduplicated
    shared.deliver_due()
    assert len(hook.got) == 1 and mail.got == []
    with database.get_connection() as conn:
        conn.execute("UPDATE outbox SET next_attempt_at = NOW() WHERE delivered_at IS NULL")
    shared.deliver_due()
    assert len(hook.got) == 1 and len(mail.got) == 1 and mail.got[0]["incident_id"] == incident


def test_outbox_gives_up_after_the_retries(shared, monkeypatch):
    broken = Channel("webhook", fail_times=99)
    monkeypatch.setattr(alerts, "CHANNELS", [broken])
    with database.get_connection() as conn:
        conn.execute("UPDATE outbox SET delivered_at = NOW() WHERE delivered_at IS NULL")
    shared.enqueue("alert", {"event": "critical_incident", "fields": {"incident_id": 1}, "channel": "webhook"})
    for _ in range(len(state.OUTBOX_RETRY_S) + 1):
        with database.get_connection() as conn:
            conn.execute("UPDATE outbox SET next_attempt_at = NOW() WHERE delivered_at IS NULL AND failed_at IS NULL")
        shared.deliver_due()
    with database.get_connection() as conn:
        row = conn.execute("SELECT attempts, failed_at, last_error FROM outbox ORDER BY id DESC LIMIT 1").fetchone()
    assert row["failed_at"] is not None and row["attempts"] == len(state.OUTBOX_RETRY_S) + 1 and row["last_error"] == "OSError"


def test_two_workers_never_deliver_the_same_item(shared, monkeypatch):
    """SELECT ... FOR UPDATE SKIP LOCKED: concurrent workers split the queue.
    Expected: each of 20 items delivered exactly once"""
    seen, lock = [], threading.Lock()

    def handler(item):
        with lock:
            seen.append(item["n"])

    with database.get_connection() as conn:
        conn.execute("UPDATE outbox SET delivered_at = NOW() WHERE delivered_at IS NULL")
    workers = [state.PostgresStore(), state.PostgresStore()]
    for w in workers:
        w.on("demo", handler)
    for n in range(20):
        shared.enqueue("demo", {"n": n})
    threads = [threading.Thread(target=lambda w=w: [w.deliver_due(limit=3) for _ in range(10)]) for w in workers]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert sorted(seen) == list(range(20))
