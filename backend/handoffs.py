"""Safe Redirect: from an unapproved AI service to the company's Secure AI Chat.

On an UNAPPROVED AI site the extension offers "continue safely in the company AI". If the user
agrees, the extension sends the prompt here and gets a one-time link /app/#handoff=<token>.
The User Dashboard redeems the token (signed-in user) and puts the prompt in its input box; it
is never sent automatically, and sending it runs the normal scan + pseudonymisation.

- The prompt is kept ONLY in this process's memory, for HANDOFF_TTL_SECONDS, and is deleted
  when redeemed (single use). It is never written to the database or logs.
- The token travels in the URL fragment, which browsers do not send to servers; the dashboard
  removes it from the address bar at once, and a used or expired token is worthless.
- The database keeps metadata only (provider, team, created / redeemed, by whom) for the
  Admin Console metrics.
- Several backend processes would need a shared store (e.g. Redis) instead of _store.
"""
import hashlib
import secrets
import threading
import time

from database import get_connection

HANDOFF_TTL_SECONDS = 120
MAX_PENDING = 2000
STATUS_RANK = {"APPROVED": 0, "REVIEW": 1, "UNAPPROVED": 2}

_lock = threading.Lock()
_store: dict[str, dict] = {}


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _prune(now: float) -> None:
    for key in [k for k, v in _store.items() if v["expires"] <= now]:
        del _store[key]


def create(prompt: str, provider_key: str, team_label: str | None, install_id: int | None) -> str:
    """Stores the prompt in memory and returns the one-time token."""
    with get_connection() as conn:
        row = conn.execute(
            "INSERT INTO safe_handoffs (provider_key, team_label, install_id) VALUES (%s, %s, %s) RETURNING id",
            (provider_key, team_label, install_id)).fetchone()
    token = secrets.token_urlsafe(24)
    now = time.monotonic()
    with _lock:
        _prune(now)
        if len(_store) >= MAX_PENDING:                     # bounded memory: drop the oldest
            del _store[min(_store, key=lambda k: _store[k]["expires"])]
        _store[_digest(token)] = {"prompt": prompt, "provider_key": provider_key, "id": row["id"],
                                  "expires": now + HANDOFF_TTL_SECONDS}
    return token


def redeem(token: str, user_id: int) -> dict | None:
    """The prompt for a valid, unused, unexpired token (then forgotten), else None."""
    with _lock:
        _prune(time.monotonic())
        entry = _store.pop(_digest(token), None)
    if entry is None:
        return None
    with get_connection() as conn:
        conn.execute("UPDATE safe_handoffs SET redeemed_at = NOW(), redeemed_by = %s WHERE id = %s",
                     (user_id, entry["id"]))
        tool = conn.execute("SELECT provider_name FROM shadow_ai_tools WHERE provider_key = %s ORDER BY id LIMIT 1",
                            (entry["provider_key"],)).fetchone()
    name = (tool or {}).get("provider_name") or entry["provider_key"]
    return {"prompt": entry["prompt"], "provider_key": entry["provider_key"], "provider_name": name}


def pending_count() -> int:
    with _lock:
        _prune(time.monotonic())
        return len(_store)


# ------------------------------------------------------------------ provider status
_status_cache: dict = {"at": 0.0, "by_provider": {}}


def provider_status(provider_key: str) -> str | None:
    """Most restrictive inventory status of the provider's domains (cached 30 s)."""
    with _lock:
        fresh = time.monotonic() - _status_cache["at"] < 30
        cached = _status_cache["by_provider"]
    if not fresh:
        with get_connection() as conn:
            rows = conn.execute("SELECT provider_key, status FROM shadow_ai_tools").fetchall()
        cached = {}
        for r in rows:
            current = cached.get(r["provider_key"])
            if current is None or STATUS_RANK.get(r["status"], 0) > STATUS_RANK.get(current, 0):
                cached[r["provider_key"]] = r["status"]
        with _lock:
            _status_cache.update(at=time.monotonic(), by_provider=cached)
    return cached.get(provider_key)


def invalidate_status_cache() -> None:
    with _lock:
        _status_cache["at"] = 0.0


# ------------------------------------------------------------------ metrics
def summary(days: int) -> dict:
    with get_connection() as conn:
        totals = conn.execute(
            """SELECT COUNT(*)::int AS created, COUNT(redeemed_at)::int AS redeemed
                 FROM safe_handoffs WHERE created_at > NOW() - make_interval(days => %s)""", (days,)).fetchone()
        by_provider = conn.execute(
            """SELECT h.provider_key, COALESCE(MAX(t.provider_name), h.provider_key) AS provider_name,
                      COUNT(*)::int AS created, COUNT(h.redeemed_at)::int AS redeemed
                 FROM safe_handoffs h LEFT JOIN shadow_ai_tools t ON t.provider_key = h.provider_key
                WHERE h.created_at > NOW() - make_interval(days => %s)
                GROUP BY h.provider_key ORDER BY created DESC""", (days,)).fetchall()
        by_team = conn.execute(
            """SELECT COALESCE(team_label, 'Unassigned') AS team_label,
                      COUNT(*)::int AS created, COUNT(redeemed_at)::int AS redeemed
                 FROM safe_handoffs WHERE created_at > NOW() - make_interval(days => %s)
                GROUP BY 1 ORDER BY created DESC LIMIT 20""", (days,)).fetchall()
        visits = conn.execute(
            """SELECT COUNT(*)::int AS n FROM shadow_ai_events
                WHERE status_at_time = 'UNAPPROVED' AND observed_at > NOW() - make_interval(days => %s)""",
            (days,)).fetchone()
    return {**totals, "by_provider": by_provider, "by_team": by_team, "unapproved_visits": visits["n"]}
