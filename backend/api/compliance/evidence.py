"""Evidence: manual and collected, versions (hash chain), four-eyes verification."""
from __future__ import annotations

from datetime import date
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import Field

from api.compliance.common import Ctx, P, Strict, check_links, ctx, rule_error
from compliance import assessment, collectors, store
from compliance import evidence as ev
from compliance.assessment import RuleError
from compliance.model import EVIDENCE_ADD

router = APIRouter()


class EvidenceBody(Strict):
    summary: str = Field(min_length=1, max_length=8000)
    reference: str | None = Field(default=None, max_length=500)
    file_sha256: str | None = Field(default=None, max_length=64)


class EvidenceCreate(Strict):
    requirement_id: str = Field(max_length=60)
    control_id: str | None = Field(default=None, max_length=60)
    evidence_type: str = Field(max_length=30)
    title: str = Field(min_length=2, max_length=200)
    body: EvidenceBody
    expires_at: date | None = None


def _evidence_retention(c: Ctx) -> int:
    value = ((c.tenant.get("settings") or {}).get("retention") or {}).get("evidence", ev.DEFAULT_RETENTION_DAYS)
    return int(value) if isinstance(value, int) and 30 <= value <= 36500 else ev.DEFAULT_RETENTION_DAYS


@router.get(P + "/t/{tenant}/evidence")
def list_evidence(tenant: str, request: Request, requirement: str | None = None):
    c = ctx(request, tenant)
    names = store.member_names(c.tid)
    return {"evidence": [{**e, "author": names.get(e["author_id"]), "reviewer": names.get(e["reviewer_id"]),
                          "expired": assessment.is_expired(e["expires_at"])}
                         for e in store.list_evidence(c.tid, requirement)]}


@router.post(P + "/t/{tenant}/evidence", status_code=201)
def create_evidence(tenant: str, body: EvidenceCreate, request: Request):
    c = ctx(request, tenant, EVIDENCE_ADD)
    req = check_links(body.requirement_id, body.control_id)
    if body.evidence_type not in ev.EVIDENCE_TYPES:
        raise HTTPException(status_code=422, detail="Άγνωστο είδος τεκμηρίου.")
    try:
        clean = ev.clean_body(body.body.model_dump(exclude_none=True))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    eid = store.create_evidence(c.tid, framework=req["framework"], requirement_id=body.requirement_id,
                                control_id=body.control_id, evidence_type=body.evidence_type, title=body.title, body=clean,
                                expires_at=body.expires_at, retention_days=_evidence_retention(c), actor=c.user)
    return {"id": eid}


class CollectBody(Strict):
    collector: str = Field(max_length=40)
    requirement_id: str = Field(max_length=60)
    control_id: str | None = Field(default=None, max_length=60)


@router.post(P + "/t/{tenant}/evidence/collect", status_code=201)
def collect_evidence(tenant: str, body: CollectBody, request: Request):
    """Automatic technical evidence from NexGuard itself, stored as UNVERIFIED (a person reviews it)."""
    c = ctx(request, tenant, EVIDENCE_ADD)
    req = check_links(body.requirement_id, body.control_id)
    if body.collector not in collectors.COLLECTORS:
        raise HTTPException(status_code=422, detail="Άγνωστη αυτόματη συλλογή.")
    snapshot = collectors.collect(body.collector)
    clean = ev.clean_body({"summary": f"Αυτόματη συλλογή «{body.collector}» από το NexGuard", "snapshot": snapshot})
    eid = store.create_evidence(c.tid, framework=req["framework"], requirement_id=body.requirement_id,
                                control_id=body.control_id,
                                evidence_type=collectors.EVIDENCE_TYPE.get(body.collector, "configuration"),
                                title=f"NexGuard: {body.collector} ({snapshot['collected_at'][:10]})", body=clean,
                                expires_at=None, retention_days=_evidence_retention(c), actor=c.user)
    return {"id": eid}


@router.get(P + "/t/{tenant}/evidence/{evidence_id}")
def evidence_detail(tenant: str, evidence_id: int, request: Request):
    c = ctx(request, tenant)
    row = store.get_evidence(c.tid, evidence_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    names = store.member_names(c.tid)
    integrity = ev.verify_chain(c.tid, evidence_id, row["versions"])
    if integrity["ok"] and row["chain_head"] and integrity["head"] != row["chain_head"]:
        integrity = {**integrity, "ok": False, "problem": "η κεφαλή της αλυσίδας δεν ταιριάζει"}
    return {"evidence": {**row, "author": names.get(row["author_id"]), "reviewer": names.get(row["reviewer_id"]),
                         "versions": [{**v, "created_by": names.get(v["created_by"])} for v in row["versions"]]},
            "integrity": integrity}


class VersionBody(Strict):
    body: EvidenceBody


@router.post(P + "/t/{tenant}/evidence/{evidence_id}/versions", status_code=201)
def add_version(tenant: str, evidence_id: int, body: VersionBody, request: Request):
    c = ctx(request, tenant, EVIDENCE_ADD)
    try:
        clean = ev.clean_body(body.body.model_dump(exclude_none=True))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not store.add_evidence_version(c.tid, evidence_id, clean, c.user):
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    return {"ok": True}


class EvidenceReview(Strict):
    decision: Literal["verified", "rejected"]


@router.post(P + "/t/{tenant}/evidence/{evidence_id}/review")
def review_evidence(tenant: str, evidence_id: int, body: EvidenceReview, request: Request):
    c = ctx(request, tenant)
    row = store.get_evidence(c.tid, evidence_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    try:
        assessment.check_evidence_verification(evidence=row, actor_id=c.user["id"], permissions=c.perms)
    except RuleError as exc:
        raise rule_error(exc) from exc
    if not ev.verify_chain(c.tid, evidence_id, row["versions"])["ok"]:
        raise HTTPException(status_code=409, detail="Η ακεραιότητα του τεκμηρίου δεν επαληθεύεται: δεν μπορεί να εγκριθεί.")
    if not store.review_evidence(c.tid, evidence_id, body.decision, c.user):
        raise HTTPException(status_code=403, detail="Δεν μπορείς να επαληθεύσεις δικό σου τεκμήριο.")
    return {"ok": True}
