"""Remediation plans, assessment snapshots and the overview (progress, pending work, deadlines)."""
from __future__ import annotations

from datetime import date
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import Field

from api.compliance.common import P, Strict, catalogue, check_links, ctx, requirement_rows
from compliance import assessment, records, reports, store
from compliance.model import EDIT

router = APIRouter()


class RemediationCreate(Strict):
    requirement_id: str = Field(max_length=60)
    title: str = Field(min_length=3, max_length=200)
    risk: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] | None = None
    owner_id: int | None = None
    due_date: date | None = None


@router.get(P + "/t/{tenant}/remediations")
def remediations(tenant: str, request: Request):
    c = ctx(request, tenant)
    names = store.member_names(c.tid)
    return {"remediations": [{**r, "owner": names.get(r["owner_id"])} for r in store.list_remediations(c.tid)]}


@router.post(P + "/t/{tenant}/remediations", status_code=201)
def create_remediation(tenant: str, body: RemediationCreate, request: Request):
    c = ctx(request, tenant, EDIT)
    check_links(body.requirement_id, None)
    if body.owner_id is not None and not store.is_member(c.tid, body.owner_id):
        raise HTTPException(status_code=422, detail="Ο υπεύθυνος πρέπει να είναι μέλος του οργανισμού.")
    return {"id": store.create_remediation(c.tid, body.requirement_id, body.title, body.risk, body.owner_id,
                                           body.due_date, c.user)}


class RemediationState(Strict):
    state: Literal["open", "in_progress", "done", "cancelled"]


@router.post(P + "/t/{tenant}/remediations/{remediation_id}/state")
def remediation_state(tenant: str, remediation_id: int, body: RemediationState, request: Request):
    c = ctx(request, tenant, EDIT)
    if not store.set_remediation_state(c.tid, remediation_id, body.state, c.user):
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    return {"ok": True}


@router.post(P + "/t/{tenant}/assessments", status_code=201)
def snapshot(tenant: str, request: Request, scope: str = "unified"):
    c = ctx(request, tenant, EDIT)
    if scope != "unified" and scope not in catalogue().frameworks:
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    rows = requirement_rows(c, None if scope == "unified" else scope)
    snap = [{k: r[k] for k in ("id", "status", "applies", "risk", "version", "verified_evidence")} for r in rows]
    return {"id": store.save_assessment(c.tid, scope, assessment.summarize(rows), snap, c.user)}


@router.get(P + "/t/{tenant}/assessments")
def assessment_history(tenant: str, request: Request):
    c = ctx(request, tenant)
    return {"assessments": store.assessments(c.tid)}


# ================================================================================== overview (dashboard)
CASE_REGISTERS = ("gdpr_dsr", "gdpr_breach", "nis2_incidents", "cra_vulnerabilities", "gr_investigations", "dora_incidents",
                  "ai_incidents")


@router.get(P + "/t/{tenant}/overview")
def overview(tenant: str, request: Request):
    c = ctx(request, tenant)
    reg = catalogue()
    rows = requirement_rows(c)
    prof = store.profile(c.tid)
    proposals = assessment.propose_applicability(reg, (prof or {}).get("facts") or {})
    decisions = store.applicability(c.tid)
    reviews = store.catalog_reviews(c.tid)
    frameworks = []
    for fw in reg.frameworks.values():
        fw_rows = [r for r in rows if r["framework"] == fw.id]
        dec = decisions.get(fw.id)
        review = reviews.get(fw.id)
        cat = reg.catalogs[fw.id]
        frameworks.append({
            "id": fw.id, "short": fw.short, "name": fw.name, "optional": fw.optional,
            "proposal": {"result": proposals[fw.id].result, "reasons": list(proposals[fw.id].reasons),
                         "missing_facts": list(proposals[fw.id].missing_facts)},
            "decision": dec, "summary": assessment.summarize(fw_rows),
            "catalog": {"version": cat.version, "review_status": cat.review_status,
                        "reviewed": bool(review and review["checksum"] == cat.checksum and review["decision"] == "approved"),
                        "change_pending": bool(review and review["checksum"] != cat.checksum)},
        })
    pending = []
    for fw_id, dec in decisions.items():
        if dec["state"] == "proposed":
            pending.append({"kind": "applicability", "id": dec["id"], "framework": fw_id, "decided_by": dec["decided_by"]})
    for f in frameworks:
        if not f["catalog"]["reviewed"]:
            pending.append({"kind": "catalog", "framework": f["id"], "version": f["catalog"]["version"]})
    readable = [r for r in CASE_REGISTERS if records.can_read(reg.registers[r], c.perms)]
    overrides = (c.tenant.get("settings") or {}).get("deadlines") or {}
    deadlines = []
    for row in store.open_cases(c.tid, readable):
        spec = reg.registers[row["register"]]
        for d in records.deadlines(spec, row, overrides):
            deadlines.append({**d, "record_id": row["id"], "register": row["register"], "register_label": spec.label})
    for row in store.open_cases(c.tid, [r.id for r in reg.registers.values() if r.workflow and any(
            t.four_eyes for ts in r.workflow.transitions.values() for t in ts) and records.can_read(r, c.perms)]):
        spec = reg.registers[row["register"]]
        if spec.workflow is not None and row["state"] in ("in_review", "requested", "done"):
            pending.append({"kind": "record", "id": row["id"], "register": row["register"], "register_label": spec.label,
                            "state": spec.workflow.states.get(row["state"], row["state"])})
    names = store.member_names(c.tid)
    for p in pending:
        if "decided_by" in p:
            p["decided_by"] = names.get(p["decided_by"])
    return {
        "tenant": {"slug": c.tenant["slug"], "name": c.tenant["name"]},
        "me": {"roles": sorted(c.roles), "permissions": sorted(c.perms), "user_id": c.user["id"]},
        "summary": assessment.summarize(rows), "frameworks": frameworks,
        "gaps": assessment.gap_analysis(rows)[:50],
        "pending": pending, "deadlines": sorted(deadlines, key=lambda d: d["due_at"])[:50],
        "remediations": [{**r, "owner": names.get(r["owner_id"])} for r in store.list_remediations(c.tid)
                         if r["state"] in ("open", "in_progress")][:50],
        "history": store.assessments(c.tid, 20),
        "members": [{"id": k, "name": v} for k, v in sorted(names.items(), key=lambda x: x[1] or "")],
        "disclaimer": reports.DISCLAIMER,
    }
