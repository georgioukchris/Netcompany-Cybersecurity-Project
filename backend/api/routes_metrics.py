"""GET /metrics for Prometheus (metrics.py). Enabled only with METRICS_TOKEN (Authorization: Bearer ...);
the token can read counts and nothing else."""
import hmac
import os

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import PlainTextResponse

from core import database
from observability import metrics
from core import state
from version import __version__

router = APIRouter()


def _gauges() -> dict[str, tuple[str, float]]:
    gauges = {"nexguard_up": ("1 when the API answers", 1.0)}
    stats = database.pool_stats()
    for key in ("pool_size", "pool_available", "requests_waiting"):
        if key in stats:
            gauges[f"nexguard_db_{key}"] = (f"Database pool: {key}", float(stats[key]))
    if isinstance(state.get_store(), state.PostgresStore):
        try:
            with database.get_connection() as conn:
                row = database.one(conn.execute("""SELECT COUNT(*) FILTER (WHERE delivered_at IS NULL AND failed_at IS NULL) AS pending,
                                                          COUNT(*) FILTER (WHERE failed_at IS NOT NULL) AS failed FROM outbox"""))
            gauges["nexguard_outbox_pending"] = ("Outbox items waiting for delivery", float(row["pending"]))
            gauges["nexguard_outbox_failed"] = ("Outbox items given up", float(row["failed"]))
        except Exception:  # noqa: BLE001 - metrics never fail because the database is down
            gauges["nexguard_up"] = ("1 when the API answers", 0.5)
    return gauges


@router.get("/metrics", include_in_schema=False)
def prometheus(request: Request):
    token = os.getenv("METRICS_TOKEN", "")
    given = request.headers.get("authorization", "")
    if not token:
        raise HTTPException(status_code=404, detail="Not found")
    if not hmac.compare_digest(given.encode(), f"Bearer {token}".encode()):
        raise HTTPException(status_code=401, detail="Invalid metrics token")
    body = metrics.render(_gauges()) + f'nexguard_build_info{{version="{__version__}"}} 1\n'
    return PlainTextResponse(body, media_type="text/plain; version=0.0.4")
