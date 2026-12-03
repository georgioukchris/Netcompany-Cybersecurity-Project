"""Catalogue metadata (no tenant data) and the tenants the caller belongs to."""
from __future__ import annotations


from fastapi import APIRouter, HTTPException, Request
from pydantic import Field

from api.compliance.common import P, Strict, TENANT, catalogue, signed_in_user, spec_json
from compliance import collectors, reports, store
from compliance import evidence as ev
from compliance.model import (RISK_LEVELS, ROLE_LABELS, ROLES,
                              STATUSES)

router = APIRouter()


@router.get(P + "/meta")
def meta(request: Request):
    signed_in_user(request)
    reg = catalogue()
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
        "registers": {r.id: spec_json(r) for r in reg.registers.values()},
        "controls": list(reg.controls.values()),
        "disclaimer": reports.DISCLAIMER,
    }


@router.get(P + "/tenants")
def my_tenants(request: Request):
    user = signed_in_user(request)
    return {"tenants": store.tenants_of(user["id"]), "can_create": user["role"] == "admin"}


class TenantCreate(Strict):
    slug: str = Field(pattern=TENANT)
    name: str = Field(min_length=2, max_length=120)


@router.post(P + "/tenants", status_code=201)
def create_tenant(body: TenantCreate, request: Request):
    user = signed_in_user(request)
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Μόνο διαχειριστής της πλατφόρμας δημιουργεί οργανισμούς.")
    row = store.create_tenant(body.slug, body.name, user["id"], user)
    if row is None:
        raise HTTPException(status_code=409, detail="Υπάρχει ήδη οργανισμός με αυτό το αναγνωριστικό.")
    return row
