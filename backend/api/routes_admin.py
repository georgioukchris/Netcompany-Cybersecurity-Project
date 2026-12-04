"""Admin console: incidents, DLP policy, intelligence, Shadow AI inventory.

Database errors are not caught here: main.py answers every psycopg error the same way (503, and a
schema upgrade when tables/columns are missing), and a programming error stays a logged 500 instead
of looking like an outage. A new route needs no try/except of its own."""
import csv
import io
from datetime import datetime, UTC

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import Response

from dlp import handoffs
from dlp import honeytokens
from identity import installs
from observability import ledger
from dlp import policy_versions
from observability import security_log
from compliance import store as compliance_store
from api.deps import admin_actor, require_admin, session_user_from
from api.incident_filters import parse_filters
from api.schemas import IncidentActionRequest, ShadowToolStatusRequest
from core.database import (
    get_connection,
    TransitionError,
    get_incident,
    get_incident_activity,
    get_incident_context,
    get_intelligence_rows,
    incident_stats,
    search_incidents,
    get_shadow_events,
    get_shadow_inventory,
    seed_demo_shadow_events,
    transition_incident,
    update_shadow_tool_status,
)
from dlp.intelligence import (
    RESOLUTION_CATEGORIES,
    TRANSITIONS,
    analyse_incident,
    build_intelligence,
    categorize_findings,
)
from dlp.datatypes import TYPES
from dlp.policy import CATEGORY_LABELS, policy_rows

router = APIRouter()


def with_categories(incident: dict) -> dict:
    return {**incident, **categorize_findings(incident.get("findings"))}


@router.get("/api/admin/incidents", dependencies=[Depends(require_admin)])
def admin_incidents(request: Request, status: str | None = None, risk: str | None = None,
                    provider: str | None = None, category: str | None = None, q: str | None = None,
                    since: str | None = None, until: str | None = None, person: str | None = None,
                    limit: int = 50, offset: int = 0):
    """The incident queue, filtered, sorted and paged by the server. status=ACTIVE (open work) is
    in triage order (highest risk, then longest waiting); everything else newest first.
    `stats` covers all incidents (not only this page): KPIs, MTTR, latest id (live updates).
    `person` (one person's incidents) needs an authorised investigation of that person."""
    filters, triage = parse_filters(status, risk, provider, category, q, since, until, person)
    _require_investigation_for_person(filters, request)
    rows, total = search_incidents(filters, max(1, min(limit, 200)), max(0, min(offset, 100_000)), triage)
    return {"incidents": [with_categories(r) for r in rows], "total": total, "stats": incident_stats(),
            "resolution_categories": RESOLUTION_CATEGORIES}


CSV_MAX_ROWS = 10_000
CSV_COLUMNS = ("id", "created_at", "status", "risk", "action", "provider", "source", "content_type",
               "primary_category", "categories", "finding_types", "assigned_to", "resolution_category",
               "resolution_note", "user_confirmed_at")


def csv_cell(value) -> str:
    """Spreadsheet-safe text: a cell starting with = + - @ (or tab / CR) is not run as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def csv_row(incident: dict) -> list[str]:
    x = with_categories(incident)
    values = {"id": x["id"], "created_at": x["created_at"], "status": x["status"], "risk": x["risk"],
              "action": x["action"], "provider": x["tool_name"], "source": x["user_id"],
              "content_type": x.get("content_type"), "primary_category": x.get("primary_category"),
              "categories": " ".join(x.get("categories") or []),
              "finding_types": " ".join(f"{f.get('type')}:{f.get('count', 1)}" for f in (x.get("findings") or [])),
              "assigned_to": x.get("assigned_to"), "resolution_category": x.get("resolution_category"),
              "resolution_note": x.get("resolution_note"), "user_confirmed_at": x.get("user_confirmed_at")}
    return [csv_cell(values[c]) for c in CSV_COLUMNS]


@router.get("/api/admin/incidents.csv", dependencies=[Depends(require_admin)])
def admin_incidents_csv(request: Request, status: str | None = None, risk: str | None = None,
                        provider: str | None = None, category: str | None = None, q: str | None = None,
                        since: str | None = None, until: str | None = None, person: str | None = None):
    """CSV of the incidents matching the same filters as the queue (metadata only, at most
    CSV_MAX_ROWS rows, newest first). Opens in Excel (UTF-8 with BOM)."""
    filters, _ = parse_filters(status, risk, provider, category, q, since, until, person)
    _require_investigation_for_person(filters, request)
    rows, total = search_incidents(filters, CSV_MAX_ROWS, 0, False)
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(CSV_COLUMNS)
    writer.writerows(csv_row(r) for r in rows)
    actor, _ = admin_actor(request)
    security_log.event("incidents_exported", actor=actor, rows=len(rows), total=total)
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M")
    return Response("\ufeff" + out.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="nexguard-incidents-{stamp}.csv"',
                             "X-Total-Count": str(total), "Cache-Control": "no-store"})


PERSON_CONTEXT = ("same_source_24h", "same_source_open")


def _require_investigation_for_person(filters: dict, request: Request) -> None:
    """One person's incidents (the `person` filter) only under an authorised investigation of that person
    (ν. 4624/2019 art. 27); each such search is an audit event. 403 otherwise."""
    if not filters.get("person"):
        return
    investigation = compliance_store.investigation_for_person(filters["person"])
    if investigation is None:
        raise HTTPException(status_code=403, detail="Η αναζήτηση περιστατικών ενός προσώπου χρειάζεται εγκεκριμένη "
                                                    "διερεύνηση γι' αυτό το πρόσωπο (Compliance Center, ν. 4624/2019).")
    actor, _ = admin_actor(request)
    security_log.event("investigation_context_viewed", actor=actor, investigation_id=investigation, scope="person_search")


@router.get("/api/admin/incidents/{incident_id}", dependencies=[Depends(require_admin)])
def admin_incident_detail(incident_id: int, request: Request):
    """Full technical analysis for INVESTIGATE. Metadata only: no prompt, no values.

    The person's other activity (their incidents around this one) is shown only under an authorised
    investigation that names this incident (ν. 4624/2019 art. 27, gr_investigations register, approved by a
    second person); every such view is an audit event. Otherwise the case is handled on its own facts."""
    incident = get_incident(incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    related, provider_status = get_incident_context(incident)
    investigation = compliance_store.authorised_investigation(incident_id)
    if investigation is None:
        related = {k: v for k, v in related.items() if k not in PERSON_CONTEXT}
    else:
        actor, _ = admin_actor(request)
        security_log.event("investigation_context_viewed", actor=actor, incident_id=incident_id,
                           investigation_id=investigation)
    return {
        "incident": with_categories(incident),
        "investigation_id": investigation,
        "analysis": analyse_incident(incident, related, provider_status),
        "activity": get_incident_activity(incident_id),
        # Honeytoken hits: which protected document the text came from.
        "leak_sources": honeytokens.hits_for_incident(incident_id),
        # The extension install that reported it (revocable from the case view), if any.
        "install": installs.get_install(incident["install_id"]) if incident.get("install_id") else None,
    }


@router.post("/api/admin/incidents/{incident_id}/actions", dependencies=[Depends(require_admin)])
def admin_incident_action(incident_id: int, request: IncidentActionRequest, http_request: Request,
                          x_admin_token: str | None = Header(default=None)):
    """ACKNOWLEDGE / INVESTIGATE / RESOLVE. RESOLVE requires a category and a reason."""
    if not x_admin_token:
        user = session_user_from(http_request)
        if user:
            # The signed-in admin's e-mail: unambiguous, and found again by GDPR erasure.
            request.analyst = user["email"][:254]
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
    if updated is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"incident": with_categories(updated)}


# Time windows offered by the dashboard and the trend granularity for each.
INTEL_WINDOWS = {1: 300, 24: 3600, 168: 86400}   # 1 h -> 5 min, 24 h -> 1 h, 7 d -> 1 day


@router.get("/api/admin/policy", dependencies=[Depends(require_admin)])
def admin_policy():
    """The DLP matrix in force (category -> types -> action), for the dashboard."""
    rules, version = policy_versions.effective(None)
    return {"rows": policy_rows(rules), "version": version, "rules": rules,
            "floors": {t.key: t.floor for t in TYPES if t.floor}, "labels": CATEGORY_LABELS}


@router.get("/api/admin/intelligence", dependencies=[Depends(require_admin)])
def admin_intelligence(hours: int = 24):
    """Sensitive Data Intelligence: finding counts per category. Never values or prompts.
    hours: 1, 24 or 168 (7 days)."""
    if hours not in INTEL_WINDOWS:
        raise HTTPException(status_code=422, detail="hours must be 1, 24 or 168")
    bucket = INTEL_WINDOWS[hours]
    return build_intelligence(*get_intelligence_rows(hours, bucket), hours=hours, bucket_seconds=bucket)


@router.get("/api/admin/security-audit", dependencies=[Depends(require_admin)])
def admin_security_audit(limit: int = 100):
    return {"events": installs.recent_audit(max(1, min(limit, 500)))}


@router.get("/api/admin/shadow/inventory", dependencies=[Depends(require_admin)])
def admin_shadow_inventory():
    return {"tools": get_shadow_inventory()}


@router.get("/api/admin/shadow/events", dependencies=[Depends(require_admin)])
def admin_shadow_events(limit: int = 100):
    return {"events": get_shadow_events(max(1, min(limit, 500)))}


@router.patch("/api/admin/shadow/tools/{tool_id}", dependencies=[Depends(require_admin)])
def admin_update_shadow_tool(tool_id: int, request: ShadowToolStatusRequest, http_request: Request):
    actor, _ = admin_actor(http_request)
    tool = update_shadow_tool_status(tool_id, request.status)
    handoffs.invalidate_status_cache()   # Safe Redirect sees the new status at once
    if tool is not None:
        installs.audit(actor, "AI_TOOL_STATUS", tool["domain"], request.status)
    if tool is None:
        raise HTTPException(status_code=404, detail="AI tool not found")
    return {"tool": tool}


@router.post("/api/admin/shadow/demo-seed", dependencies=[Depends(require_admin)])
def admin_seed_shadow_demo():
    return {"inserted": seed_demo_shadow_events(), "source": "synthetic-demo"}


@router.get("/api/admin/audit/verify", dependencies=[Depends(require_admin)])
def admin_audit_verify():
    """Recompute the audit ledger's hash chain and check every checkpoint (see ledger.py)."""
    with get_connection() as conn:
        result = ledger.verify(conn)
    return {**result, "public_key": ledger.public_key()}


@router.post("/api/admin/audit/checkpoint", dependencies=[Depends(require_admin)])
def admin_audit_checkpoint(request: Request):
    """Record (and sign, with SIGNING_KEY) the current head of the ledger; copied to the SIEM."""
    actor, _ = admin_actor(request)
    with get_connection() as conn, conn.transaction():
        cp = ledger.checkpoint(conn)
    security_log.event("audit_checkpoint_requested", actor=actor)
    if cp is None:
        raise HTTPException(status_code=409, detail="Το ledger είναι κενό.")
    return cp
