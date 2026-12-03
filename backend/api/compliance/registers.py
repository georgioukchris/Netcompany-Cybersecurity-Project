"""Registers (records of processing, DSRs, breaches, incidents, ...): records, workflows, deadlines."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import Field

from api.compliance.common import Ctx, P, Strict, catalogue, ctx, require, rule_error
from compliance import records, store
from compliance.assessment import RuleError
from compliance.model import (EDIT, SENSITIVE)

router = APIRouter()


def _spec(register: str):
    spec = catalogue().registers.get(register)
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
        raise rule_error(exc) from exc
    if not store.move_record(c.tid, record_id, row["state"], body.to, c.user):
        raise HTTPException(status_code=409, detail="Η κατάσταση άλλαξε στο μεταξύ.")
    return {"ok": True}
