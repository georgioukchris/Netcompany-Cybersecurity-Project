"""Compliance Center API — /api/v1/compliance (versioned; the rest of the API is unversioned for
backward compatibility). One module per area; `router` joins them for main.py.

Security model (enforced in common.ctx, never in the page):
  * signed-in session; MFA on the session unless COMPLIANCE_MFA=optional (compliance data includes
    breaches, data-subject requests and investigations);
  * tenant in the path, membership checked on EVERY request; a tenant you are not a member of answers 404
    exactly like one that does not exist (no enumeration);
  * every action needs a permission of the member's roles (compliance.model.PERMISSIONS);
  * writes: same-origin Origin header REQUIRED (stricter than the rest of the app), rate-limited per user;
  * bodies are strict pydantic models (extra fields rejected: no mass assignment).

A new area = a module here with its own `router`, added to AREAS.
"""
from fastapi import APIRouter

from api.compliance import evidence, members, organisation, registers, reports, requirements, work

AREAS = (organisation, requirements, registers, evidence, work, reports, members)

router = APIRouter(tags=["compliance"])
for _area in AREAS:
    router.include_router(_area.router)
