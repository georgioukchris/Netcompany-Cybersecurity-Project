"""Safe Redirect: from an unapproved AI service to the company's Secure AI Chat.

On an UNAPPROVED AI site the extension offers "continue safely in the company AI". If the user
agrees, the extension sends the prompt here and gets a one-time link /app/#handoff=<token>.
The User Dashboard redeems the token (signed-in user) and puts the prompt in its input box; it
is never sent automatically, and sending it runs the normal scan + pseudonymisation.

- The prompt is kept for HANDOFF_TTL_SECONDS in the short-lived state store (state.py: this process's
  memory, or with STATE_BACKEND=postgres an UNLOGGED table that backups skip), always encrypted with
  DATA_ENCRYPTION_KEY and bound to its token, and deleted when redeemed (single use). It is never
  written to the incident tables or logs.
- The token travels in the URL fragment, which browsers do not send to servers; the dashboard
  removes it from the address bar at once, and a used or expired token is worthless.
- The database keeps metadata only (provider, team, created / redeemed, by whom) for the
  Admin Console metrics.
"""
import hashlib
import secrets
import threading
import time

import crypto_box
import state
from database import get_connection, one

HANDOFF_TTL_SECONDS = 120
MAX_PENDING = 2000              # unredeemed links kept at once (any store); beyond it create() refuses
STATUS_RANK = {"APPROVED": 0, "REVIEW": 1, "UNAPPROVED": 2}

HANDOFF_NS = "handoff"
_lock = threading.Lock()


class HandoffsFull(RuntimeError):
    """MAX_PENDING links are waiting: no new one until some are redeemed or expire."""


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create(prompt: str, provider_key: str, team_label: str | None, install_id: int | None) -> str:
    """Keeps the prompt for HANDOFF_TTL_SECONDS in the shared state store (state.py), encrypted with
    DATA_ENCRYPTION_KEY and bound to the token, and returns the one-time token. The database row holds
    metadata only. Raises HandoffsFull (nothing stored) while MAX_PENDING links are waiting, so the
    store of encrypted prompts stays bounded whatever the state backend (audit finding RES-01)."""
    if pending_count() >= MAX_PENDING:
        raise HandoffsFull(f"{MAX_PENDING} hand-offs pending")
    with get_connection() as conn:
        row = one(conn.execute(
            "INSERT INTO safe_handoffs (provider_key, team_label, install_id) VALUES (%s, %s, %s) RETURNING id",
            (provider_key, team_label, install_id)))
    token = secrets.token_urlsafe(24)
    digest = _digest(token)
    state.get_store().put(HANDOFF_NS, digest, {
        "prompt": crypto_box.encrypt(prompt, f"handoff:{digest}"), "provider_key": provider_key, "id": row["id"],
    }, HANDOFF_TTL_SECONDS)
    return token


def redeem(token: str, user_id: int) -> dict | None:
    """The prompt for a valid, unused, unexpired token (then forgotten), else None."""
    digest = _digest(token)
    entry = state.get_store().take(HANDOFF_NS, digest)
    if entry is None:
        return None
    prompt = crypto_box.decrypt(entry["prompt"], f"handoff:{digest}")
    with get_connection() as conn:
        conn.execute("UPDATE safe_handoffs SET redeemed_at = NOW(), redeemed_by = %s WHERE id = %s",
                     (user_id, entry["id"]))
        tool = conn.execute("SELECT provider_name FROM shadow_ai_tools WHERE provider_key = %s ORDER BY id LIMIT 1",
                            (entry["provider_key"],)).fetchone()
    name = (tool or {}).get("provider_name") or entry["provider_key"]
    return {"prompt": prompt, "provider_key": entry["provider_key"], "provider_name": name}


def pending_count() -> int:
    return state.get_store().count(HANDOFF_NS)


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
        totals = one(conn.execute(
            """SELECT COUNT(*)::int AS created, COUNT(redeemed_at)::int AS redeemed
                 FROM safe_handoffs WHERE created_at > NOW() - make_interval(days => %s)""", (days,)))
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
        visits = one(conn.execute(
            """SELECT COUNT(*)::int AS n FROM shadow_ai_events
                WHERE status_at_time = 'UNAPPROVED' AND observed_at > NOW() - make_interval(days => %s)""",
            (days,)))
    return {**totals, "by_provider": by_provider, "by_team": by_team, "unapproved_visits": visits["n"]}
