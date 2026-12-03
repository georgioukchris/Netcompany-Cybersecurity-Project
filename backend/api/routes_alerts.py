"""Admin Console: real-time alert channels (see alerts.py). Read-only status + a test alert."""
from fastapi import APIRouter, Depends, Request

from observability import alerts
from observability import security_log
from api.deps import admin_actor, check_same_origin, require_admin

router = APIRouter()


@router.get("/api/admin/alerts", dependencies=[Depends(require_admin)])
def alert_status():
    """Which channels are configured and which events alert. No addresses or URLs are returned."""
    enabled = alerts.enabled_events()
    return {"channels": [{"name": c.name, "configured": c.configured()} for c in alerts.CHANNELS],
            "events": [{"key": k, "label": v, "enabled": k in enabled} for k, v in alerts.EVENTS.items()]}


@router.post("/api/admin/alerts/test", dependencies=[Depends(require_admin)])
def alert_test(http_request: Request):
    """Sends a clearly marked test alert through every configured channel (in the background)."""
    check_same_origin(http_request)
    actor, _ = admin_actor(http_request)
    queued = any(c.configured() for c in alerts.CHANNELS)
    if queued:
        alerts.enqueue("critical_incident", {"provider": "test", "source": f"test από {actor}"})
    security_log.event("alert_test", actor=actor, queued=queued)
    return {"queued": queued}
