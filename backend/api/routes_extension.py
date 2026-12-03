"""Extension identity (enrol / rotate / central policy) and admin install management."""

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from identity import access
from dlp import file_scan
from identity import installs
from core import limits
from dlp import policy_versions
from identity import signing
from observability import security_log
from api.deps import admin_actor, client_ip, require_admin, require_extension
from api.schemas import EnrollCodeRequest

router = APIRouter()


# ------------------------- Extension identity & central policy -------------------------
# The SERVER is the source of truth for the extension's security settings. The extension
# cannot switch Prompt Guard off; it applies this policy and fails closed without it.
EXTENSION_POLICY = {
    "prompt_guard_required": True,
    "user_can_disable": False,
    "file_inspection_required": True,
    "block_unknown_files": True,
    "max_file_bytes": file_scan.MAX_FILE_BYTES,
    "supported_kinds": sorted(file_scan.SUPPORTED_KINDS - {"doc"}),
    # Real values are never written into the AI site's page; they are shown only in the
    # extension's own "Restore" view.
    "restore_in_page": False,
    "fail_closed": True,
}


class EnrollRequest(BaseModel):
    code: str = Field(min_length=16, max_length=40)
    extension_version: str | None = Field(default=None, max_length=20, pattern=r"^[0-9A-Za-z.\-]{1,20}$")


@router.post("/api/extension/enroll")
def extension_enroll(body: EnrollRequest, request: Request):
    """One-time enrolment code (from an admin) -> this install's own credential."""
    ip = client_ip(request)
    if not limits.enroll_rate.allow(f"ip:{ip}"):
        raise HTTPException(status_code=429, detail="Πάρα πολλές προσπάθειες. Δοκίμασε ξανά αργότερα.")
    result = installs.enroll(body.code, body.extension_version)
    if result is None:
        security_log.event("enroll_failed", ip=ip)
        raise HTTPException(status_code=400, detail="Ο κωδικός εγγραφής δεν είναι έγκυρος, έχει λήξει ή έχει χρησιμοποιηθεί.")
    install, credential = result
    installs.audit(install["created_by"] or "admin", "INSTALL_ENROLLED", install["install_uid"], f"ομάδα {install['team_label']}")
    security_log.event("install_enrolled", install=install["install_uid"], team=install["team_label"])
    return {"credential": credential, "install_uid": install["install_uid"], "team_label": install["team_label"],
            "expires_at": install["expires_at"], "policy": signed_policy(install["install_uid"], install["team_label"]),
            # Pinned by the extension: from now on it accepts only verdicts / policies signed with it.
            "signing_key": signing.public_key()}


@router.post("/api/extension/rotate")
def extension_rotate(request: Request, client: access.InstallClient = Depends(require_extension)):
    """New secret for this install; the old one stops working at once (reuse => revocation)."""
    result = installs.rotate(client.install_id, client.install_hash)
    if result is None:
        raise HTTPException(status_code=409, detail="Η ανανέωση των credentials δεν ήταν δυνατή.")
    credential, expires = result
    security_log.event("install_rotated", client=client.audit_id)
    return {"credential": credential, "expires_at": expires}


def signed_policy(install_uid: str, team: str) -> dict:
    """The extension's policy, signed (signing.py). policy_seq only grows (versions only move forward),
    so the extension refuses an older policy (anti-rollback)."""
    _, version = policy_versions.effective(team)
    seq = int(version[1:].split("-")[0]) if version.startswith("v") else 0
    payload = {**EXTENSION_POLICY, "policy_version": version, "policy_seq": seq, "install": install_uid,
               "team_label": team}
    return {**payload, "signature": signing.sign("nexguard-policy-v1", payload)}


@router.get("/api/extension/policy")
def extension_policy(client: access.InstallClient = Depends(require_extension)):
    return {**signed_policy(client.install_uid, client.team), "credential_rotate": client.rotate}


@router.post("/api/admin/installs/enroll-code", dependencies=[Depends(require_admin)])
def admin_create_enroll_code(body: EnrollCodeRequest, request: Request):
    actor, _ = admin_actor(request)
    code, expires = installs.create_enrollment_code(body.team_label, actor)
    installs.audit(actor, "ENROLL_CODE_CREATED", body.team_label, f"λήγει {expires.isoformat(timespec='minutes')}")
    # Shown once; only its hash is stored.
    return {"code": code, "team_label": body.team_label, "expires_at": expires}


@router.get("/api/admin/installs", dependencies=[Depends(require_admin)])
def admin_list_installs():
    return {"installs": installs.list_installs()}


class RevokeRequest(BaseModel):
    reason: str = Field(default="revoked by admin", min_length=3, max_length=120)


@router.post("/api/admin/installs/{install_id}/revoke", dependencies=[Depends(require_admin)])
def admin_revoke_install(install_id: int, body: RevokeRequest, request: Request):
    actor, _ = admin_actor(request)
    row = installs.revoke(install_id, body.reason)
    if row is None:
        raise HTTPException(status_code=404, detail="Install not found")
    installs.audit(actor, "INSTALL_REVOKED", row["install_uid"], body.reason)
    security_log.event("install_revoked", reason="admin", install=row["install_uid"], actor=actor)
    return {"ok": True, "install_uid": row["install_uid"], "revoked_at": row["revoked_at"]}
