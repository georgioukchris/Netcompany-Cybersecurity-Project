"""Compliance Center API — /api/v1/compliance (versioned; the rest of the API is unversioned for
backward compatibility).

Security model (enforced here, never in the page):
  * signed-in session; MFA on the session unless COMPLIANCE_MFA=optional (compliance data includes
    breaches, data-subject requests and investigations);
  * tenant in the path, membership checked on EVERY request; a tenant you are not a member of answers 404
    exactly like one that does not exist (no enumeration);
  * every action needs a permission of the member's roles (compliance.model.PERMISSIONS);
  * writes: same-origin Origin header REQUIRED (stricter than the rest of the app), rate-limited per user;
  * bodies are strict pydantic models (extra fields rejected: no mass assignment).
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

import limits
import security_log
from api.deps import session_user_from
from compliance import assessment, collectors, records, registry, reports, store
from compliance import evidence as ev
from compliance.assessment import RuleError
from compliance.model import (EDIT, EVIDENCE_ADD, EXPORT, LEGAL_DECIDE, MEMBERS, RISK_LEVELS, ROLE_LABELS, ROLES,
                              SENSITIVE, STATUSES, VIEW, permissions_of)

router = APIRouter(tags=["compliance"])
P = "/api/v1/compliance"            # full paths in the decorators (the offline test shim ignores router prefixes)
TENANT = r"^[a-z0-9][a-z0-9-]{1,39}$"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


@dataclass(frozen=True)
class Ctx:
    user: dict[str, Any]
    tenant: dict[str, Any]
    roles: frozenset[str]
    perms: frozenset[str]

    @property
    def tid(self) -> int:
        return int(self.tenant["id"])


def _mfa_required() -> bool:
    return os.getenv("COMPLIANCE_MFA", "required").strip().lower() != "optional"


def _user(request: Request) -> dict[str, Any]:
    user = session_user_from(request)
    if user is None:
        raise HTTPException(status_code=401, detail="Απαιτείται σύνδεση.")
    if request.method not in ("GET", "HEAD"):
        origin = request.headers.get("origin")
        if not origin or urlsplit(origin).netloc != request.headers.get("host", ""):
            raise HTTPException(status_code=403, detail="Cross-site request rejected.")
        if not limits.compliance_rate.allow(f"user:{user['id']}"):
            raise HTTPException(status_code=429, detail="Πάρα πολλά αιτήματα. Δοκίμασε ξανά σε λίγο.")
    return user


def ctx(request: Request, tenant: str, need: str = VIEW) -> Ctx:
    user = _user(request)
    found = store.membership(tenant, user["id"])
    if found is None:
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    if _mfa_required() and not user.get("mfa"):
        raise HTTPException(status_code=403, detail="Το Κέντρο Συμμόρφωσης απαιτεί σύνδεση δύο βημάτων. "
                                                    "Ενεργοποίησέ την από την κάρτα λογαριασμού.")
    tenant_row, roles = found
    c = Ctx(user, tenant_row, frozenset(roles), permissions_of(roles))
    require(c, need)
    return c


def require(c: Ctx, permission: str) -> None:
    if permission not in c.perms:
        security_log.event("compliance_denied", permission=permission, user=c.user["email"], tenant=c.tenant["slug"])
        raise HTTPException(status_code=403, detail="Ο ρόλος σου δεν επιτρέπει αυτή την ενέργεια.")


def _rule(exc: RuleError) -> HTTPException:
    return HTTPException(status_code=403 if exc.forbidden else 409, detail=str(exc))


def _reg() -> registry.Registry:
    return registry.load()


# ================================================================================== catalogue (no tenant data)
def _spec_json(spec) -> dict[str, Any]:
    wf = spec.workflow
    return {"id": spec.id, "label": spec.label, "framework": spec.framework, "sensitive": spec.sensitive,
            "description": spec.description, "requirements": list(spec.requirements), "retention_days": spec.retention_days,
            "fields": [{"id": f.id, "label": f.label, "type": f.type, "required": f.required, "personal": f.personal,
                        "options": [list(o) for o in f.options], "max_length": f.max_length} for f in spec.fields],
            "workflow": None if wf is None else {
                "initial": wf.initial, "states": wf.states, "final": list(wf.final),
                "transitions": {s: [{"to": t.to, "label": t.label, "permission": t.permission, "four_eyes": t.four_eyes}
                                    for t in ts] for s, ts in wf.transitions.items()},
                "deadlines": [{"key": d.key, "met_by": list(d.met_by), "applies_in": list(d.applies_in), "hours": d.hours,
                               "label": d.label, "source": d.source}
                              for d in wf.deadlines]}}


@router.get(P + "/meta")
def meta(request: Request):
    _user(request)
    reg = _reg()
    return {
        "statuses": list(STATUSES), "risk_levels": list(RISK_LEVELS),
        "roles": [{"id": r, "label": ROLE_LABELS[r]} for r in ROLES],
        "evidence_types": ev.EVIDENCE_TYPES, "collectors": sorted(collectors.COLLECTORS),
        "report_kinds": {k: v[0] for k, v in reports.REPORT_KINDS.items()},
        "facts": [{"id": f.id, "label": f.label, "type": f.type, "options": [list(o) for o in f.options]}
                  for f in reg.fact_specs().values()],
        "frameworks": [{"id": fw.id, "name": fw.name, "short": fw.short, "jurisdiction": fw.jurisdiction,
                        "instrument": fw.instrument, "source": fw.official_source, "optional": fw.optional,
                        "sector": fw.sector, "depends_on": list(fw.depends_on), "applicability_note": fw.applicability_note,
                        "roles_note": fw.roles_note, "timeline": [list(t) for t in fw.timeline],
                        "catalog": {"version": reg.catalogs[fw.id].version, "checksum": reg.catalogs[fw.id].checksum,
                                    "review_status": reg.catalogs[fw.id].review_status, "note": reg.catalogs[fw.id].note},
                        "registers": [r.id for r in fw.registers]} for fw in reg.frameworks.values()],
        "registers": {r.id: _spec_json(r) for r in reg.registers.values()},
        "controls": list(reg.controls.values()),
        "disclaimer": reports.DISCLAIMER,
    }


@router.get(P + "/tenants")
def my_tenants(request: Request):
    user = _user(request)
    return {"tenants": store.tenants_of(user["id"]), "can_create": user["role"] == "admin"}


class TenantCreate(Strict):
    slug: str = Field(pattern=TENANT)
    name: str = Field(min_length=2, max_length=120)


@router.post(P + "/tenants", status_code=201)
def create_tenant(body: TenantCreate, request: Request):
    user = _user(request)
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Μόνο διαχειριστής της πλατφόρμας δημιουργεί οργανισμούς.")
    row = store.create_tenant(body.slug, body.name, user["id"], user)
    if row is None:
        raise HTTPException(status_code=409, detail="Υπάρχει ήδη οργανισμός με αυτό το αναγνωριστικό.")
    return row


# ================================================================================== requirements view
def _requirement_rows(c: Ctx, framework: str | None = None) -> list[dict[str, Any]]:
    reg = _reg()
    prof = store.profile(c.tid)
    facts = (prof or {}).get("facts") or {}
    labels = reg.fact_labels()
    stored = store.statuses(c.tid)
    verified = store.verified_evidence(c.tid)
    decisions = store.applicability(c.tid)
    names = store.member_names(c.tid)
    enabled = set((c.tenant.get("settings") or {}).get("enabled_optional") or [])
    rows = []
    for rid, req in reg.requirements.items():
        if framework and req["framework"] != framework:
            continue
        applies, why = assessment.requirement_applies(req, facts, labels)
        dec = decisions.get(req["framework"])
        if dec and dec["state"] == "approved" and not dec["applicable"]:
            applies, why = False, ["Το πλαίσιο κρίθηκε μη εφαρμοστέο (εγκεκριμένη απόφαση)"]
        elif reg.frameworks[req["framework"]].optional and req["framework"] not in enabled:
            applies, why = False, ["Προαιρετικό πλαίσιο: δεν έχει ενεργοποιηθεί για τον οργανισμό"]
        st = stored.get(rid)
        rows.append({
            "id": rid, "framework": req["framework"], "article": req["article"], "title": req["title"],
            "description": req["description"], "source": req["source"], "source_ref": req.get("source_ref"),
            "effective_date": req["effective_date"], "application_date": req["application_date"],
            "publication_date": req.get("publication_date"), "version": req["version"],
            "amendments": req.get("amendments", []), "controls": req["controls"],
            "risk": (st or {}).get("risk") or req.get("risk"), "applies": applies, "applies_reasons": why,
            "status": assessment.effective_status(st, req, verified.get(rid, [])),
            "stored_status": (st or {}).get("status"), "owner_id": (st or {}).get("owner_id"),
            "owner": names.get(int((st or {}).get("owner_id") or 0)), "due_date": (st or {}).get("due_date"),
            "note": (st or {}).get("note"), "updated_at": (st or {}).get("updated_at"),
            "verified_evidence": len(verified.get(rid, [])),
        })
    return rows


@router.get(P + "/t/{tenant}/requirements")
def list_requirements(tenant: str, request: Request, framework: str | None = None):
    c = ctx(request, tenant)
    rows = _requirement_rows(c, framework)
    return {"requirements": rows, "summary": assessment.summarize(rows)}


@router.get(P + "/t/{tenant}/requirements/{requirement_id}")
def requirement_detail(tenant: str, requirement_id: str, request: Request):
    c = ctx(request, tenant)
    rows = [r for r in _requirement_rows(c) if r["id"] == requirement_id]
    if not rows:
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    names = store.member_names(c.tid)
    history = [{**h, "actor": names.get(h["actor_id"])} for h in store.status_history(c.tid, requirement_id)]
    items = [{**e, "author": names.get(e["author_id"]), "reviewer": names.get(e["reviewer_id"])}
             for e in store.list_evidence(c.tid, requirement_id)]
    return {"requirement": rows[0], "history": history, "evidence": items,
            "controls": [_reg().controls[cid] for cid in rows[0]["controls"]]}


class StatusChange(Strict):
    status: str = Field(max_length=20)
    note: str = Field(default="", max_length=4000)
    risk: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] | None = None
    owner_id: int | None = None
    due_date: date | None = None


@router.put(P + "/t/{tenant}/requirements/{requirement_id}/status")
def set_status(tenant: str, requirement_id: str, body: StatusChange, request: Request):
    c = ctx(request, tenant)
    req = _reg().requirements.get(requirement_id)
    if req is None:
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    if body.owner_id is not None and not store.is_member(c.tid, body.owner_id):
        raise HTTPException(status_code=422, detail="Ο υπεύθυνος πρέπει να είναι μέλος του οργανισμού.")
    evidence_rows = store.verified_evidence(c.tid, requirement_id).get(requirement_id, [])
    try:
        assessment.check_status_change(body.status, permissions=c.perms, note=body.note, verified_evidence=evidence_rows,
                                       actor_id=c.user["id"])
    except RuleError as exc:
        raise _rule(exc) from exc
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
    proposals = assessment.propose_applicability(_reg(), facts)
    return {"profile": prof, "proposals": {k: {"result": v.result, "reasons": list(v.reasons),
                                               "missing_facts": list(v.missing_facts)} for k, v in proposals.items()},
            "decisions": store.applicability(c.tid)}


@router.put(P + "/t/{tenant}/profile")
def save_profile(tenant: str, body: ProfileBody, request: Request):
    c = ctx(request, tenant, EDIT)
    specs = _reg().fact_specs()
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
    reg = _reg()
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
    cat = _reg().catalogs.get(framework)
    if cat is None:
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    if not body.approve and len(body.note) < 10:
        raise HTTPException(status_code=422, detail="Η απόρριψη χρειάζεται αιτιολόγηση.")
    store.review_catalog(c.tid, framework, cat.version, cat.checksum, body.approve, body.note, c.user)
    return {"ok": True, "version": cat.version}


# ================================================================================== registers & cases
def _spec(register: str):
    spec = _reg().registers.get(register)
    if spec is None:
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    return spec


def _record_out(c: Ctx, spec, row: dict[str, Any], names: dict[int, str]) -> dict[str, Any]:
    overrides = (c.tenant.get("settings") or {}).get("deadlines") or {}
    return {"id": row["id"], "register": row["register"], "state": row["state"], "version": row["version"],
            "data": records.unseal(spec, c.tid, row["data"], c.perms),
            "created_by": names.get(row["created_by"]), "created_at": row["created_at"],
            "updated_by": names.get(row["updated_by"]), "updated_at": row["updated_at"],
            "retention_until": row["retention_until"], "deadlines": records.deadlines(spec, row, overrides)}


@router.get(P + "/t/{tenant}/registers/{register}")
def list_register(tenant: str, register: str, request: Request):
    c = ctx(request, tenant)
    spec = _spec(register)
    if not records.can_read(spec, c.perms):
        raise HTTPException(status_code=403, detail="Το μητρώο περιέχει ευαίσθητα δεδομένα.")
    names = store.member_names(c.tid)
    return {"records": [_record_out(c, spec, r, names) for r in store.list_records(c.tid, register)]}


class RecordCreate(Strict):
    data: dict[str, Any]


@router.post(P + "/t/{tenant}/registers/{register}", status_code=201)
def create_record(tenant: str, register: str, body: RecordCreate, request: Request):
    c = ctx(request, tenant)
    spec = _spec(register)
    require(c, SENSITIVE if spec.sensitive else EDIT)
    try:
        clean = records.validate(spec, body.data)
    except RuleError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    retention = ((c.tenant.get("settings") or {}).get("retention") or {}).get(register, spec.retention_days)
    state = spec.workflow.initial if spec.workflow else "active"
    return {"id": store.create_record(c.tid, register, records.seal(spec, c.tid, clean), state, retention, c.user)}


@router.get(P + "/t/{tenant}/records/{record_id}")
def get_record(tenant: str, record_id: int, request: Request):
    c = ctx(request, tenant)
    row = store.get_record(c.tid, record_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    spec = _spec(row["register"])
    if not records.can_read(spec, c.perms):
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    names = store.member_names(c.tid)
    events = [{**e, "actor": names.get(e["actor_id"])} for e in store.record_events(c.tid, record_id)]
    return {"record": _record_out(c, spec, row, names), "events": events}


class RecordUpdate(Strict):
    version: int
    data: dict[str, Any]


@router.patch(P + "/t/{tenant}/records/{record_id}")
def update_record(tenant: str, record_id: int, body: RecordUpdate, request: Request):
    c = ctx(request, tenant)
    row = store.get_record(c.tid, record_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    spec = _spec(row["register"])
    require(c, SENSITIVE if spec.sensitive else EDIT)
    if spec.workflow and row["state"] in spec.workflow.final:
        raise HTTPException(status_code=409, detail="Η εγγραφή έχει κλείσει και δεν αλλάζει.")
    if spec.workflow and row["state"] == "approved":
        raise HTTPException(status_code=409, detail="Εγκεκριμένη εγγραφή: επέστρεψέ την σε πρόχειρο για αλλαγές.")
    try:
        clean = records.validate(spec, body.data, partial=True)
    except RuleError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    result = store.update_record(c.tid, record_id, body.version, records.seal(spec, c.tid, clean), c.user)
    if result == "conflict":
        raise HTTPException(status_code=409, detail="Η εγγραφή άλλαξε στο μεταξύ. Ανανέωσε και δοκίμασε ξανά.")
    if result == "missing":
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    return {"ok": True}


class Move(Strict):
    to: str = Field(max_length=30)


@router.post(P + "/t/{tenant}/records/{record_id}/transition")
def transition(tenant: str, record_id: int, body: Move, request: Request):
    c = ctx(request, tenant)
    row = store.get_record(c.tid, record_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    spec = _spec(row["register"])
    if not records.can_read(spec, c.perms):
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    try:
        records.check_transition(spec, row, body.to, actor_id=c.user["id"], permissions=c.perms)
    except RuleError as exc:
        raise _rule(exc) from exc
    if not store.move_record(c.tid, record_id, row["state"], body.to, c.user):
        raise HTTPException(status_code=409, detail="Η κατάσταση άλλαξε στο μεταξύ.")
    return {"ok": True}


# ================================================================================== evidence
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


def _check_links(requirement_id: str, control_id: str | None) -> dict[str, Any]:
    reg = _reg()
    req = reg.requirements.get(requirement_id)
    if req is None:
        raise HTTPException(status_code=422, detail="Άγνωστη απαίτηση.")
    if control_id is not None and control_id not in req["controls"]:
        raise HTTPException(status_code=422, detail="Ο έλεγχος δεν αντιστοιχεί σε αυτή την απαίτηση.")
    return req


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
    req = _check_links(body.requirement_id, body.control_id)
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
    req = _check_links(body.requirement_id, body.control_id)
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
        raise _rule(exc) from exc
    if not ev.verify_chain(c.tid, evidence_id, row["versions"])["ok"]:
        raise HTTPException(status_code=409, detail="Η ακεραιότητα του τεκμηρίου δεν επαληθεύεται: δεν μπορεί να εγκριθεί.")
    if not store.review_evidence(c.tid, evidence_id, body.decision, c.user):
        raise HTTPException(status_code=403, detail="Δεν μπορείς να επαληθεύσεις δικό σου τεκμήριο.")
    return {"ok": True}


# ================================================================================== remediation, assessments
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
    _check_links(body.requirement_id, None)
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
    if scope != "unified" and scope not in _reg().frameworks:
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    rows = _requirement_rows(c, None if scope == "unified" else scope)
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
    reg = _reg()
    rows = _requirement_rows(c)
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


# ================================================================================== reports
@router.get(P + "/t/{tenant}/reports/{kind}.{fmt}")
def report(tenant: str, kind: str, fmt: str, request: Request):
    c = ctx(request, tenant, EXPORT)
    if kind not in reports.REPORT_KINDS or fmt not in ("csv", "html"):
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    reg = _reg()
    title, scope = reports.REPORT_KINDS[kind]
    rows = [r for r in _requirement_rows(c) if scope is None or r["framework"] in scope]
    names = store.member_names(c.tid)
    stamp = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    evidence_rows = [e for e in store.list_evidence(c.tid) if scope is None or e["framework"] in scope]
    filename = f"nexguard-{c.tenant['slug']}-{kind}-{datetime.now(UTC):%Y%m%d}"
    security_log.event("compliance_report", kind=kind, fmt=fmt, user=c.user["email"], tenant=c.tenant["slug"])
    if kind == "dpia":
        rows_dpia = store.list_records(c.tid, "gdpr_dpia") if records.can_read(reg.registers["gdpr_dpia"], c.perms) else []
        if fmt == "csv":
            cols = ["id", "state", "title", "residual_risk", "description", "necessity", "risks", "measures", "dpo_opinion"]
            return _download(reports.to_csv(cols, [{"id": r["id"], "state": r["state"], **r["data"]} for r in rows_dpia]),
                             filename + ".csv", "text/csv; charset=utf-8")
    if fmt == "csv":
        if kind == "evidence":
            cols = ["id", "framework", "requirement_id", "control_id", "evidence_type", "title", "current_version",
                    "verification", "author", "reviewer", "reviewed_at", "expires_at", "retention_until", "chain_head"]
            data = [{**e, "author": names.get(e["author_id"]), "reviewer": names.get(e["reviewer_id"])} for e in evidence_rows]
        else:
            cols = ["framework", "id", "article", "title", "applies", "status", "risk", "owner", "due_date", "verified_evidence",
                    "version", "application_date", "source"]
            data = rows
        return _download(reports.to_csv(cols, data), filename + ".csv", "text/csv; charset=utf-8")
    verified = [{**e, "chain_head": (e["chain_head"] or "")[:16]} for e in evidence_rows if e["verification"] == "verified"]
    verified_req = {e["requirement_id"] for e in verified}
    decisions = store.applicability(c.tid)
    sections = {
        "technical": [{**ctl, "requirements": ", ".join(ctl["requirements"])} for ctl in reg.controls.values()
                      if ctl["type"] == "technical" and (scope is None or any(
                          reg.requirements[r]["framework"] in scope for r in ctl["requirements"]))],
        "verified": verified,
        "unverified": [r for r in rows if r["status"] in ("IMPLEMENTED",) and r["id"] not in verified_req],
        "legal": [{"framework": reg.frameworks[f].short,
                   "decision": ("Εφαρμόζεται" if d["applicable"] else "Δεν εφαρμόζεται"),
                   "reasoning": d["reasoning"],
                   "approved": ("Εγκρίθηκε " + str(d["approved_at"])[:10]) if d["state"] == "approved" else
                               ("Απορρίφθηκε" if d["state"] == "rejected" else "ΕΚΚΡΕΜΕΙ έγκριση")}
                  for f, d in decisions.items() if scope is None or f in scope],
        "risks": assessment.gap_analysis(rows),
        "remediation": [{**r, "owner": names.get(r["owner_id"])} for r in store.list_remediations(c.tid)
                        if scope is None or reg.requirements.get(r["requirement_id"], {}).get("framework") in scope],
    }
    return _download(reports.to_html(title, c.tenant["name"], stamp, sections), filename + ".html", "text/html; charset=utf-8")


def _download(content: str, filename: str, media_type: str) -> Response:
    return Response(content=content, media_type=media_type, headers={
        "Content-Disposition": f'attachment; filename="{filename}"', "Content-Security-Policy": reports.REPORT_CSP,
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


# ================================================================================== members & settings
@router.get(P + "/t/{tenant}/members")
def list_members(tenant: str, request: Request):
    c = ctx(request, tenant, MEMBERS)
    return {"members": store.members(c.tid)}


class Grant(Strict):
    email: str = Field(min_length=3, max_length=254)
    role: Literal["compliance_admin", "dpo", "security_officer", "legal_reviewer", "internal_auditor", "executive_readonly"]


@router.post(P + "/t/{tenant}/members", status_code=201)
def grant_member(tenant: str, body: Grant, request: Request):
    c = ctx(request, tenant, MEMBERS)
    if not store.grant(c.tid, body.email, body.role, c.user):
        raise HTTPException(status_code=404, detail="Δεν υπάρχει ενεργός χρήστης με αυτό το e-mail.")
    return {"ok": True}


@router.delete(P + "/t/{tenant}/members/{user_id}/{role}")
def revoke_member(tenant: str, user_id: int, role: str, request: Request):
    c = ctx(request, tenant, MEMBERS)
    result = store.revoke(c.tid, user_id, role, c.user)
    if result == "last_admin":
        raise HTTPException(status_code=409, detail="Ο τελευταίος Compliance Administrator δεν αφαιρείται.")
    if result == "missing":
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    return {"ok": True}


class Settings(Strict):
    deadlines: dict[str, int] = Field(default_factory=dict)          # Deadline.key -> hours
    retention: dict[str, int] = Field(default_factory=dict)          # register id / "evidence" -> days
    enabled_optional: list[str] = Field(default_factory=list)        # optional frameworks switched on (e.g. dora)


@router.put(P + "/t/{tenant}/settings")
def update_settings(tenant: str, body: Settings, request: Request):
    c = ctx(request, tenant, MEMBERS)
    reg = _reg()
    keys = {d.key for r in reg.registers.values() if r.workflow for d in r.workflow.deadlines}
    if any(k not in keys or not 1 <= v <= 24 * 366 for k, v in body.deadlines.items()):
        raise HTTPException(status_code=422, detail="Άγνωστη προθεσμία ή μη έγκυρη τιμή ωρών.")
    if any((k not in reg.registers and k != "evidence") or not 30 <= v <= 36500 for k, v in body.retention.items()):
        raise HTTPException(status_code=422, detail="Μη έγκυρη περίοδος διατήρησης (30–36500 ημέρες).")
    if any(f not in reg.frameworks or not reg.frameworks[f].optional for f in body.enabled_optional):
        raise HTTPException(status_code=422, detail="Άγνωστο προαιρετικό πλαίσιο.")
    store.update_settings(c.tid, body.model_dump(), c.user)
    return {"ok": True}

