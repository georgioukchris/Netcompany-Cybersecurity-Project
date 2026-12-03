"""Shared by every compliance route: strict bodies, the request context (session, MFA, tenant membership,
permissions, same-origin writes, rate limit) and catalogue helpers."""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict

from core import limits
from observability import security_log
from api.deps import session_user_from
from compliance import assessment, registry, store
from compliance.assessment import RuleError
from compliance.model import (VIEW, permissions_of)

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


def signed_in_user(request: Request) -> dict[str, Any]:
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
    user = signed_in_user(request)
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


def rule_error(exc: RuleError) -> HTTPException:
    return HTTPException(status_code=403 if exc.forbidden else 409, detail=str(exc))


def catalogue() -> registry.Registry:
    return registry.load()


# ================================================================================== catalogue (no tenant data)
def spec_json(spec) -> dict[str, Any]:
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


def requirement_rows(c: Ctx, framework: str | None = None) -> list[dict[str, Any]]:
    reg = catalogue()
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


def check_links(requirement_id: str, control_id: str | None) -> dict[str, Any]:
    reg = catalogue()
    req = reg.requirements.get(requirement_id)
    if req is None:
        raise HTTPException(status_code=422, detail="Άγνωστη απαίτηση.")
    if control_id is not None and control_id not in req["controls"]:
        raise HTTPException(status_code=422, detail="Ο έλεγχος δεν αντιστοιχεί σε αυτή την απαίτηση.")
    return req
