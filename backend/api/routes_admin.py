"""Admin console: incidents, DLP policy, intelligence, Shadow AI inventory."""
import logging

from fastapi import APIRouter, Depends, Header, HTTPException, Request

import installs
from api.deps import admin_actor, require_admin, session_user_from
from api.schemas import IncidentActionRequest, ShadowToolStatusRequest
from database import (
    TransitionError,
    get_incident,
    get_incident_activity,
    get_incident_context,
    get_intelligence_rows,
    get_recent_incidents,
    get_shadow_events,
    get_shadow_inventory,
    seed_demo_shadow_events,
    transition_incident,
    update_shadow_tool_status,
)
from intelligence import (
    RESOLUTION_CATEGORIES,
    TRANSITIONS,
    analyse_incident,
    build_intelligence,
    categorize_findings,
)
from policy import CATEGORY_LABELS, POLICY_TABLE

logger = logging.getLogger("ai_shield")
router = APIRouter()


def with_categories(incident: dict) -> dict:
    return {**incident, **categorize_findings(incident.get("findings"))}


@router.get("/api/admin/incidents", dependencies=[Depends(require_admin)])
def admin_incidents(limit: int = 100, include_auto_closed: bool = False,
                    x_admin_token: str | None = Header(default=None)):
    try:
        rows = get_recent_incidents(max(1, min(limit, 500)), include_auto_closed)
        return {"incidents": [with_categories(r) for r in rows],
                "resolution_categories": RESOLUTION_CATEGORIES}
    except Exception as exc:
        logger.exception("Could not load incidents")
        raise HTTPException(status_code=503, detail="Database unavailable") from exc


@router.get("/api/admin/incidents/{incident_id}", dependencies=[Depends(require_admin)])
def admin_incident_detail(incident_id: int, x_admin_token: str | None = Header(default=None)):
    """Full technical analysis for INVESTIGATE. Metadata only: no prompt, no values."""
    try:
        incident = get_incident(incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        related, provider_status = get_incident_context(incident)
        return {
            "incident": with_categories(incident),
            "analysis": analyse_incident(incident, related, provider_status),
            "activity": get_incident_activity(incident_id),
        }
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Could not load incident detail")
        raise HTTPException(status_code=503, detail="Database unavailable") from exc


@router.post("/api/admin/incidents/{incident_id}/actions", dependencies=[Depends(require_admin)])
def admin_incident_action(incident_id: int, request: IncidentActionRequest, http_request: Request,
                          x_admin_token: str | None = Header(default=None)):
    """ACKNOWLEDGE / INVESTIGATE / RESOLVE. RESOLVE requires a category and a reason."""
    if not x_admin_token:
        user = session_user_from(http_request)
        if user:
            request.analyst = (user["display_name"] or user["email"])[:60]
    rule = TRANSITIONS[request.action]
    if request.action == "RESOLVE":
        if not request.resolution_category:
            raise HTTPException(status_code=422, detail="Το RESOLVE απαιτεί κατηγορία επίλυσης.")
        if not request.note or len(request.note) < 10:
            raise HTTPException(status_code=422, detail="Το RESOLVE απαιτεί αιτιολογία (τουλάχιστον 10 χαρακτήρες).")
    try:
        updated = transition_incident(
            incident_id, request.action, rule["to"], rule["from"], request.analyst,
            request.note, request.resolution_category if request.action == "RESOLVE" else None,
        )
    except TransitionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Could not update incident status")
        raise HTTPException(status_code=503, detail="Database unavailable") from exc
    if updated is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"incident": with_categories(updated)}


# Time windows offered by the dashboard and the trend granularity for each.
INTEL_WINDOWS = {1: 300, 24: 3600, 168: 86400}   # 1 h -> 5 min, 24 h -> 1 h, 7 d -> 1 day


@router.get("/api/admin/policy", dependencies=[Depends(require_admin)])
def admin_policy(x_admin_token: str | None = Header(default=None)):
    """The DLP matrix in force (category -> types -> action), for the dashboard."""
    return {"rows": [{**row, "type_labels": [CATEGORY_LABELS.get(t, t) for t in row["types"]]}
                     for row in POLICY_TABLE]}


@router.get("/api/admin/intelligence", dependencies=[Depends(require_admin)])
def admin_intelligence(hours: int = 24, x_admin_token: str | None = Header(default=None)):
    """Sensitive Data Intelligence: finding counts per category. Never values or prompts.
    hours: 1, 24 or 168 (7 days)."""
    if hours not in INTEL_WINDOWS:
        raise HTTPException(status_code=422, detail="hours must be 1, 24 or 168")
    bucket = INTEL_WINDOWS[hours]
    try:
        return build_intelligence(*get_intelligence_rows(hours, bucket), hours=hours, bucket_seconds=bucket)
    except Exception as exc:
        logger.exception("Could not build intelligence")
        raise HTTPException(status_code=503, detail="Database unavailable") from exc


@router.get("/api/admin/security-audit", dependencies=[Depends(require_admin)])
def admin_security_audit(limit: int = 100):
    return {"events": installs.recent_audit(max(1, min(limit, 500)))}


@router.get("/api/admin/shadow/inventory", dependencies=[Depends(require_admin)])
def admin_shadow_inventory(x_admin_token: str | None = Header(default=None)):
    try:
        return {"tools": get_shadow_inventory()}
    except Exception as exc:
        logger.exception("Could not load Shadow AI inventory")
        raise HTTPException(status_code=503, detail="Shadow AI inventory unavailable") from exc


@router.get("/api/admin/shadow/events", dependencies=[Depends(require_admin)])
def admin_shadow_events(limit: int = 100, x_admin_token: str | None = Header(default=None)):
    try:
        return {"events": get_shadow_events(max(1, min(limit, 500)))}
    except Exception as exc:
        logger.exception("Could not load Shadow AI events")
        raise HTTPException(status_code=503, detail="Shadow AI events unavailable") from exc


@router.patch("/api/admin/shadow/tools/{tool_id}", dependencies=[Depends(require_admin)])
def admin_update_shadow_tool(tool_id: int, request: ShadowToolStatusRequest, http_request: Request):
    actor, _ = admin_actor(http_request)
    try:
        tool = update_shadow_tool_status(tool_id, request.status)
        if tool is not None:
            installs.audit(actor, "AI_TOOL_STATUS", tool["domain"], request.status)
    except Exception as exc:
        logger.exception("Could not update Shadow AI policy")
        raise HTTPException(status_code=503, detail="Could not update AI tool status") from exc
    if tool is None:
        raise HTTPException(status_code=404, detail="AI tool not found")
    return {"tool": tool}


@router.post("/api/admin/shadow/demo-seed", dependencies=[Depends(require_admin)])
def admin_seed_shadow_demo(x_admin_token: str | None = Header(default=None)):
    try:
        count = seed_demo_shadow_events()
        return {"inserted": count, "source": "synthetic-demo"}
    except Exception as exc:
        logger.exception("Could not seed synthetic Shadow AI events")
        raise HTTPException(status_code=503, detail="Could not create demo events") from exc
