"""Two-step sign-in, account side: each signed-in user manages their own MFA; an admin can reset
another user's MFA (lost phone). The sign-in step itself is in routes_auth.py (/api/auth/mfa)."""
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

import auth
import mfa
import security_log
from api.deps import admin_actor, check_same_origin, require_admin, session_user_from

router = APIRouter()


class MfaCodeRequest(BaseModel):
    code: str = Field(min_length=6, max_length=20)


def _me(request: Request) -> dict:
    user = session_user_from(request)
    if user is None:
        raise HTTPException(status_code=401, detail="Απαιτείται σύνδεση.")
    check_same_origin(request)
    return user


def _required_for(user: dict) -> bool:
    return user["role"] == "admin" and mfa.admin_mfa_required()


@router.get("/api/auth/mfa")
def mfa_status(request: Request):
    user = _me(request)
    return {**mfa.status(user["id"]), "required": _required_for(user)}


@router.post("/api/auth/mfa/setup")
def mfa_setup(request: Request):
    """A new secret for the authenticator app (active only after /enable with a valid code)."""
    user = _me(request)
    try:
        secret = mfa.start_setup(user["id"])
    except ValueError as exc:
        raise HTTPException(status_code=409, detail="Το MFA είναι ήδη ενεργό.") from exc
    return {"secret": secret, "otpauth_uri": mfa.otpauth_uri(secret, user["email"])}


@router.post("/api/auth/mfa/enable")
def mfa_enable(body: MfaCodeRequest, request: Request):
    user = _me(request)
    codes = mfa.confirm_setup(user["id"], body.code)
    if not codes:
        raise HTTPException(status_code=400, detail="Λάθος κωδικός. Έλεγξε την ώρα του κινητού και δοκίμασε ξανά.")
    auth.log_activity(user["email"], "MFA", user["email"], "ενεργοποίηση MFA")
    security_log.event("mfa_enabled", user=user["email"])
    return {"recovery_codes": codes}


@router.post("/api/auth/mfa/disable")
def mfa_disable(body: MfaCodeRequest, request: Request):
    """Needs a current code (or a recovery code). Not allowed where MFA is required."""
    user = _me(request)
    if _required_for(user):
        raise HTTPException(status_code=409, detail="Το MFA είναι υποχρεωτικό για διαχειριστές.")
    if mfa.verify(user["id"], body.code) is None:
        auth.login_by_email.hit(user["email"])
        raise HTTPException(status_code=400, detail="Λάθος κωδικός επαλήθευσης.")
    mfa.disable(user["id"])
    auth.log_activity(user["email"], "MFA", user["email"], "απενεργοποίηση MFA")
    security_log.event("mfa_disabled", user=user["email"])
    return {"ok": True}


@router.post("/api/admin/users/{user_id}/mfa-reset", dependencies=[Depends(require_admin)])
def admin_mfa_reset(user_id: int, request: Request):
    """Lost phone: removes the user's MFA and signs them out everywhere; at the next sign-in an
    admin sets it up again (ADMIN_MFA=required). An admin cannot reset their own MFA this way."""
    check_same_origin(request)
    actor, me_id = admin_actor(request)
    if user_id == me_id:
        raise HTTPException(status_code=409, detail="Δεν μπορείς να επαναφέρεις το δικό σου MFA.")
    user = auth.get_user(user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="Ο χρήστης δεν βρέθηκε.")
    mfa.disable(user_id)
    auth.delete_user_sessions(user_id)
    auth.log_activity(actor, "MFA", user["email"], "επαναφορά MFA από διαχειριστή")
    security_log.event("mfa_reset", actor=actor, user=user["email"])
    return {"ok": True}
