"""The short-lived shared state of one server (core/state.py, STATE_BACKEND=memory) as the product uses it:
a sign-in challenge that is used once, a Safe Redirect link that expires, an alert sent once per incident,
a login limiter with a sliding window, a full namespace that drops the entry closest to expiry, and the
outbox that delivers alerts without letting a broken channel break the request."""
import threading
import time

import pytest

from core import state


def test_one_time_values_are_used_once_and_expire():
    """MFA challenge: taken once; a Safe Redirect link: gone after its TTL; an edit can delete the entry.
    Expected: second take None; expired get None; update returning None removes it; delete is idempotent"""
    store = state.MemoryStore()
    store.put("mfa", "challenge-1", {"user": 7}, ttl=60)
    assert store.take("mfa", "challenge-1") == {"user": 7}
    assert store.take("mfa", "challenge-1") is None
    store.put("handoff", "h1", {"prompt": "Ανάλυσε τα έξοδα"}, ttl=0.05)
    time.sleep(0.08)
    assert store.get("handoff", "h1") is None
    store.put("mfa", "challenge-2", {"tries": 0}, ttl=60)
    assert store.update("mfa", "challenge-2", lambda v: {**v, "tries": v["tries"] + 1}) == {"tries": 1}
    assert store.update("mfa", "challenge-2", lambda v: None) is None and store.get("mfa", "challenge-2") is None
    assert store.update("mfa", "missing", lambda v: v) is None
    store.delete("mfa", "missing")
    store.delete("never-used-namespace", "x")


def test_an_alert_is_sent_once_and_a_full_namespace_drops_the_oldest():
    """first() de-duplicates alerts per incident; a namespace at max_items evicts the entry expiring first.
    Expected: True then False; count stays at the bound; the short-lived entry is the one dropped"""
    store = state.MemoryStore(max_items=3)
    assert store.first("alert-sent", "incident-41", ttl=600) is True
    assert store.first("alert-sent", "incident-41", ttl=600) is False
    store.put("links", "short", {}, ttl=10)
    store.put("links", "a", {}, ttl=100)
    store.put("links", "b", {}, ttl=100)
    store.put("links", "c", {}, ttl=100)
    assert store.count("links") == 3 and store.get("links", "short") is None


def test_login_limiter_window_slides_and_can_be_cleared():
    """Five wrong passwords within the window count; older ones fall out; a successful sign-in clears.
    Expected: 5, then 0 after the window, then cleared"""
    store = state.MemoryStore()
    for _ in range(5):
        n = store.hits("login", "maria@corp.gr", window=0.1, add=True)
    assert n == 5
    time.sleep(0.12)
    assert store.hits("login", "maria@corp.gr", window=0.1) == 0
    store.hits("login", "maria@corp.gr", window=60, add=True)
    store.clear_hits("login", "maria@corp.gr")
    assert store.hits("login", "maria@corp.gr", window=60) == 0


def test_outbox_delivers_in_the_background_and_survives_a_broken_channel(caplog):
    """Alerts go through the outbox: delivered off the request thread; a failing channel is logged, not raised;
    an unknown topic is a programming error. Expected: delivered payload; failure logged; RuntimeError"""
    store = state.MemoryStore()
    delivered = threading.Event()
    store.on("alert", lambda payload: delivered.set() if payload["incident"] == 41 else None)
    store.enqueue("alert", {"incident": 41})
    assert delivered.wait(2)
    store.on("broken", lambda payload: 1 / 0)
    store.enqueue("broken", {"x": 1})
    deadline = time.monotonic() + 2
    while "not retried" not in caplog.text and time.monotonic() < deadline:
        time.sleep(0.02)
    assert "Outbox item broken failed" in caplog.text
    with pytest.raises(RuntimeError):
        store.enqueue("nobody-listens", {})


def test_the_backend_is_chosen_from_the_environment_and_handlers_follow_the_store(monkeypatch):
    """STATE_BACKEND picks memory by default; a store set later still gets the registered handlers."""
    monkeypatch.delenv("STATE_BACKEND", raising=False)
    assert state.backend_name() == "memory"
    monkeypatch.setenv("STATE_BACKEND", " Postgres ")
    assert state.backend_name() == "postgres"
    seen = []
    state.on("audit-test", seen.append)
    fresh = state.MemoryStore()
    state.use(fresh)
    fresh.enqueue("audit-test", {"ok": True})
    deadline = time.monotonic() + 2
    while not seen and time.monotonic() < deadline:
        time.sleep(0.02)
    assert seen == [{"ok": True}]
