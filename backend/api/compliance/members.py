"""Tenant members (roles) and tenant settings."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import Field

from api.compliance.common import P, Strict, catalogue, ctx
from compliance import store
from compliance.model import MEMBERS

router = APIRouter()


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
    reg = catalogue()
    keys = {d.key for r in reg.registers.values() if r.workflow for d in r.workflow.deadlines}
    if any(k not in keys or not 1 <= v <= 24 * 366 for k, v in body.deadlines.items()):
        raise HTTPException(status_code=422, detail="Άγνωστη προθεσμία ή μη έγκυρη τιμή ωρών.")
    if any((k not in reg.registers and k != "evidence") or not 30 <= v <= 36500 for k, v in body.retention.items()):
        raise HTTPException(status_code=422, detail="Μη έγκυρη περίοδος διατήρησης (30–36500 ημέρες).")
    if any(f not in reg.frameworks or not reg.frameworks[f].optional for f in body.enabled_optional):
        raise HTTPException(status_code=422, detail="Άγνωστο προαιρετικό πλαίσιο.")
    store.update_settings(c.tid, body.model_dump(), c.user)
    return {"ok": True}
