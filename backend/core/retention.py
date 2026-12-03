"""Data retention: records older than DATA_RETENTION_DAYS are deleted (GDPR storage limitation).

Only metadata is ever stored (types, counts, provider, team, timestamps: never prompts, files or
values), but even that is kept no longer than needed. The purge runs once at start-up and then
once a day (main.py lifespan). DATA_RETENTION_DAYS=0 keeps everything (no purge).

Covered: incidents (their activity log goes with them: ON DELETE CASCADE), Shadow AI events,
honeytoken hits, Safe Redirect handoffs, account activity, the security-policy audit, and extension
installs that have been revoked or expired for longer than the retention.
Not covered: users, active installs, honeytokens and the Shadow AI inventory (configuration, not
events), and sessions / reset links / enrolment codes (they expire and are pruned on use).
A new event table = one line in PURGES (and a case in tests/integration/test_database.py).
"""
from __future__ import annotations

import asyncio
import logging
import os

from typing import LiteralString

from core.database import get_connection

logger = logging.getLogger("ai_shield")

DEFAULT_DAYS = 365
MIN_DAYS = 30                      # a typo such as "3" must not wipe the incident history
INTERVAL_SECONDS = 24 * 3600

# One fixed statement per table (no SQL built from strings). %s = the retention in days.
# honeytoken_hits before incidents: a hit keeps pointing at its incident until both go.
PURGES: tuple[tuple[str, LiteralString], ...] = (
    ("honeytoken_hits", "DELETE FROM honeytoken_hits WHERE observed_at < NOW() - make_interval(days => %s)"),
    ("incidents", "DELETE FROM incidents WHERE created_at < NOW() - make_interval(days => %s)"),
    ("shadow_ai_events", "DELETE FROM shadow_ai_events WHERE observed_at < NOW() - make_interval(days => %s)"),
    ("safe_handoffs", "DELETE FROM safe_handoffs WHERE created_at < NOW() - make_interval(days => %s)"),
    ("account_activity", "DELETE FROM account_activity WHERE created_at < NOW() - make_interval(days => %s)"),
    ("security_policy_audit",
     "DELETE FROM security_policy_audit WHERE created_at < NOW() - make_interval(days => %s)"),
    # Installs that can no longer authenticate (revoked or expired) for longer than the retention.
    ("extension_installs",
     ("DELETE FROM extension_installs WHERE LEAST(COALESCE(revoked_at, 'infinity'), expires_at)"
      " < NOW() - make_interval(days => %s)")),
)


def parse_days(raw: str | None) -> int:
    """DATA_RETENTION_DAYS as an int. ValueError for anything that is not 0 or >= MIN_DAYS."""
    value = (raw or "").strip()
    if not value:
        return DEFAULT_DAYS
    if not value.isdigit():
        raise ValueError("DATA_RETENTION_DAYS must be a whole number of days")
    days = int(value)
    if days != 0 and days < MIN_DAYS:
        raise ValueError(f"DATA_RETENTION_DAYS must be 0 (keep everything) or at least {MIN_DAYS}")
    return days


def retention_days() -> int:
    return parse_days(os.getenv("DATA_RETENTION_DAYS"))


def purge(days: int | None = None) -> dict[str, int]:
    """Deletes what is older than `days`; returns the number of rows removed per table."""
    days = retention_days() if days is None else days
    if days <= 0:
        return {}
    removed = {}
    with get_connection() as conn:
        for table, sql in PURGES:
            removed[table] = conn.execute(sql, (days,)).rowcount or 0
    if any(removed.values()):
        logger.info("Data retention (%s days): removed %s", days, removed)
    return removed


async def run_daily() -> None:
    """Background task: purge now, then every INTERVAL_SECONDS. A failed run is logged and
    retried at the next interval; it never stops the API."""
    while True:
        try:
            await asyncio.to_thread(purge)
        except Exception:  # the app keeps running; the purge is retried the next day
            logger.exception("Data retention purge failed")
        try:
            # Compliance evidence / records carry their own retention date (per item), independent of DATA_RETENTION_DAYS.
            from compliance import store as compliance_store
            removed = await asyncio.to_thread(compliance_store.purge_expired)
            if any(removed.values()):
                logger.info("Compliance retention: removed %s", removed)
        except Exception:  # the app keeps running; the purge is retried the next day
            logger.exception("Compliance retention purge failed")
        await asyncio.sleep(INTERVAL_SECONDS)
