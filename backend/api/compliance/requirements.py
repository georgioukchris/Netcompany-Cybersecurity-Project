"""Requirements and their status, the organisation profile, applicability decisions, catalogue reviews."""
from __future__ import annotations

from datetime import date
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import Field

from api.compliance.common import P, Strict, catalogue, ctx, requirement_rows, rule_error
from compliance import assessment, store
from compliance.assessment import RuleError
from compliance.model import (EDIT, LEGAL_DECIDE)

router = APIRouter()


@router.get(P + "/t/{tenant}/requirements")
def list_requirements(tenant: str, request: Request, framework: str | None = None):
    c = ctx(request, tenant)
    rows = requirement_rows(c, framework)
    return {"requirements": rows, "summary": assessment.summarize(rows)}


@router.get(P + "/t/{tenant}/requirements/{requirement_id}")
def requirement_detail(tenant: str, requirement_id: str, request: Request):
    c = ctx(request, tenant)
    rows = [r for r in requirement_rows(c) if r["id"] == requirement_id]
    if not rows:
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    names = store.member_names(c.tid)
    history = [{**h, "actor": names.get(h["actor_id"])} for h in store.status_history(c.tid, requirement_id)]
    items = [{**e, "author": names.get(e["author_id"]), "reviewer": names.get(e["reviewer_id"])}
             for e in store.list_evidence(c.tid, requirement_id)]
    return {"requirement": rows[0], "history": history, "evidence": items,
            "controls": [catalogue().controls[cid] for cid in rows[0]["controls"]]}


class StatusChange(Strict):
    status: str = Field(max_length=20)
    note: str = Field(default="", max_length=4000)
    risk: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] | None = None
    owner_id: int | None = None
    due_date: date | None = None


@router.put(P + "/t/{tenant}/requirements/{requirement_id}/status")
def set_status(tenant: str, requirement_id: str, body: StatusChange, request: Request):
    c = ctx(request, tenant)
    req = catalogue().requirements.get(requirement_id)
    if req is None:
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    if body.owner_id is not None and not store.is_member(c.tid, body.owner_id):
        raise HTTPException(status_code=422, detail="Ο υπεύθυνος πρέπει να είναι μέλος του οργανισμού.")
    evidence_rows = store.verified_evidence(c.tid, requirement_id).get(requirement_id, [])
    try:
        assessment.check_status_change(body.status, permissions=c.perms, note=body.note, verified_evidence=evidence_rows,
                                       actor_id=c.user["id"])
    except RuleError as exc:
        raise rule_error(exc) from exc
    store.set_status(c.tid, requirement_id, int(req["version"]), body.status, risk=body.risk, owner_id=body.owner_id,
                     due_date=body.due_date, note=body.note, actor=c.user)
    return {"ok": True}


# ================================================================================== profile & applicability
class ProfileBody(Strict):
    facts: dict[str, bool | int | str | None]


@router.get(P + "/t/{tenant}/profile")
def get_profile(tenant: str, request: Request):
    c = ctx(request, tenant)
    prof = store.profile(c.tid)
    facts = (prof or {}).get("facts") or {}
    proposals = assessment.propose_applicability(catalogue(), facts)
    return {"profile": prof, "proposals": {k: {"result": v.result, "reasons": list(v.reasons),
                                               "missing_facts": list(v.missing_facts)} for k, v in proposals.items()},
            "decisions": store.applicability(c.tid)}


@router.put(P + "/t/{tenant}/profile")
def save_profile(tenant: str, body: ProfileBody, request: Request):
    c = ctx(request, tenant, EDIT)
    specs = catalogue().fact_specs()
    clean: dict[str, Any] = {}
    for key, value in body.facts.items():
        spec = specs.get(key)
        if spec is None:
            raise HTTPException(status_code=422, detail=f"Άγνωστο στοιχείο προφίλ: {key}")
        if value is None:
            continue
        ok = (spec.type == "bool" and isinstance(value, bool)) or \
             (spec.type == "int" and isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 10**7) or \
             (spec.type == "enum" and value in {o for o, _ in spec.options})
        if not ok:
            raise HTTPException(status_code=422, detail=f"Μη έγκυρη τιμή για «{spec.label}».")
        clean[key] = value
    return {"version": store.save_profile(c.tid, clean, c.user)}


class ApplicabilityDecision(Strict):
    applicable: bool
    reasoning: str = Field(min_length=20, max_length=8000)


@router.post(P + "/t/{tenant}/applicability/{framework}", status_code=201)
def decide(tenant: str, framework: str, body: ApplicabilityDecision, request: Request):
    c = ctx(request, tenant, LEGAL_DECIDE)
    reg = catalogue()
    if framework not in reg.frameworks:
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    prof = store.profile(c.tid)
    proposal = assessment.propose_applicability(reg, (prof or {}).get("facts") or {})[framework]
    engine = {"result": proposal.result, "reasons": list(proposal.reasons), "missing_facts": list(proposal.missing_facts)}
    return {"id": store.decide_applicability(c.tid, framework, body.applicable, body.reasoning, engine,
                                             (prof or {}).get("version"), c.user)}


class Review(Strict):
    approve: bool
    note: str = Field(default="", max_length=2000)


@router.post(P + "/t/{tenant}/applicability/decisions/{decision_id}/review")
def review_decision(tenant: str, decision_id: int, body: Review, request: Request):
    c = ctx(request, tenant, LEGAL_DECIDE)
    result = store.review_applicability(c.tid, decision_id, body.approve, c.user)
    if result == "missing":
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    if result == "own":
        raise HTTPException(status_code=403, detail="Την απόφαση εγκρίνει άλλο πρόσωπο (αρχή των τεσσάρων ματιών).")
    if result == "not_pending":
        raise HTTPException(status_code=409, detail="Η απόφαση έχει ήδη εξεταστεί.")
    return {"ok": True}


@router.post(P + "/t/{tenant}/catalogs/{framework}/review")
def review_catalog(tenant: str, framework: str, body: Review, request: Request):
    """Regulatory change management: an authorised person approves the exact catalogue version (checksum)."""
    c = ctx(request, tenant, LEGAL_DECIDE)
    cat = catalogue().catalogs.get(framework)
    if cat is None:
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    if not body.approve and len(body.note) < 10:
        raise HTTPException(status_code=422, detail="Η απόρριψη χρειάζεται αιτιολόγηση.")
    store.review_catalog(c.tid, framework, cat.version, cat.checksum, body.approve, body.note, c.user)
    return {"ok": True, "version": cat.version}
