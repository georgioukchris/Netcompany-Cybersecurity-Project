"""Admin console: DLP policy versions (policy_versions.py): drafts, what-if simulation, canary per team,
activation and rollback. Every change is in the audit ledger."""
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from dlp import policy_versions
from observability import security_log
from api.deps import admin_actor, require_admin

router = APIRouter()

Rules = dict[str, str]


class DraftRequest(BaseModel):
    changes: Rules = Field(default_factory=dict, max_length=100)
    team_overrides: dict[str, Rules] | None = Field(default=None, max_length=50)
    note: str | None = Field(default=None, max_length=300)


class CanaryRequest(BaseModel):
    teams: list[str] = Field(min_length=1, max_length=50)


def _errors(fn, *args):
    try:
        return fn(*args)
    except policy_versions.PolicyError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail="Η έκδοση πολιτικής δεν βρέθηκε.") from exc


@router.get("/api/admin/policy/versions", dependencies=[Depends(require_admin)])
def list_versions():
    _, version = policy_versions.effective(None)
    return {"versions": policy_versions.list_versions(), "in_force": version}


@router.post("/api/admin/policy/versions", dependencies=[Depends(require_admin)])
def create_draft(body: DraftRequest, request: Request):
    actor, _ = admin_actor(request)
    return _errors(policy_versions.create_draft, body.changes, body.team_overrides, body.note, actor)


@router.patch("/api/admin/policy/versions/{version_id}", dependencies=[Depends(require_admin)])
def update_draft(version_id: int, body: DraftRequest, request: Request):
    actor, _ = admin_actor(request)
    return _errors(policy_versions.update_draft, version_id, body.changes, body.team_overrides, actor)


@router.get("/api/admin/policy/versions/{version_id}/simulate", dependencies=[Depends(require_admin)])
def simulate(version_id: int, days: int = 30):
    if not 1 <= days <= 365:
        raise HTTPException(status_code=422, detail="days: 1-365")
    return _errors(policy_versions.simulate, version_id, days)


@router.post("/api/admin/policy/versions/{version_id}/canary", dependencies=[Depends(require_admin)])
def start_canary(version_id: int, body: CanaryRequest, request: Request):
    actor, _ = admin_actor(request)
    row = _errors(policy_versions.start_canary, version_id, body.teams, actor)
    security_log.event("policy_canary", actor=actor, version=version_id, teams=body.teams)
    return row


@router.post("/api/admin/policy/versions/{version_id}/activate", dependencies=[Depends(require_admin)])
def activate(version_id: int, request: Request):
    actor, _ = admin_actor(request)
    row = _errors(policy_versions.activate, version_id, actor)
    security_log.event("policy_activated", actor=actor, version=version_id, fingerprint=row["fingerprint"])
    return row


@router.post("/api/admin/policy/versions/{version_id}/rollback", dependencies=[Depends(require_admin)])
def rollback(version_id: int, request: Request):
    """A new version with the rules of version_id, activated at once."""
    actor, _ = admin_actor(request)
    row = _errors(policy_versions.rollback, version_id, actor)
    security_log.event("policy_rollback", actor=actor, to=version_id, new=row["id"])
    return row
