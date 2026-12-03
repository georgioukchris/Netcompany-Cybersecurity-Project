"""The signed-in user's own account: password change and two-step sign-in (MFA); an admin can reset
another user's MFA (lost phone). The sign-in itself is in routes_auth.py."""
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from identity import auth
from identity import mfa
from observability import security_log
from api.deps import admin_actor, check_same_origin, client_ip, require_admin, session_user_from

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
    # From now on every sign-in needs the code: other (possibly stolen) sessions end; this one counts as verified.
    token = request.cookies.get(auth.SESSION_COOKIE)
    auth.delete_other_sessions(user["id"], token)
    auth.mark_session_mfa(token)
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
        auth.login_failed(user["email"], client_ip(request))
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


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=200)
    new_password: str = Field(min_length=1, max_length=200)
    code: str | None = Field(default=None, max_length=20)


@router.post("/api/auth/password")
def change_password(body: PasswordChangeRequest, request: Request):
    """Change my own password: the current password (and, with MFA, a current code) is required.
    Wrong attempts count on the sign-in throttle. Every other session of the user ends."""
    user = _me(request)
    ip = client_ip(request)
    if auth.login_blocked(user["email"], ip):
        raise HTTPException(status_code=429, detail="Πολλές αποτυχημένες προσπάθειες. Δοκίμασε ξανά σε 15 λεπτά.")
    full = auth.get_user_by_email(user["email"])
    if not full or not auth.verify_password(body.current_password, full["password_hash"]):
        auth.login_failed(user["email"], ip)
        raise HTTPException(status_code=400, detail="Ο τρέχων κωδικός δεν είναι σωστός.")
    if mfa.is_enabled(user["id"]) and (not body.code or mfa.verify(user["id"], body.code) is None):
        auth.login_failed(user["email"], ip)
        raise HTTPException(status_code=400, detail="Χρειάζεται σωστός κωδικός επαλήθευσης από την εφαρμογή.")
    if (problem := auth.password_problem(body.new_password)):
        raise HTTPException(status_code=422, detail=problem)
    if body.new_password == body.current_password:
        raise HTTPException(status_code=422, detail="Ο νέος κωδικός πρέπει να είναι διαφορετικός.")
    auth.set_password(user["id"], body.new_password)
    auth.delete_other_sessions(user["id"], request.cookies.get(auth.SESSION_COOKIE))
    auth.log_activity(user["email"], "PASSWORD", user["email"], "αλλαγή κωδικού από τον χρήστη")
    security_log.event("password_changed", user=user["email"])
    return {"ok": True}


@router.get("/api/auth/my-data")
def my_data(request: Request):
    """The signed-in user's own data (GDPR Art. 15 / 20), as a JSON download."""
    from api.routes_users import data_export_response
    user = _me(request)
    data = auth.export_user_data(user["id"])
    if data is None:                           # account removed meanwhile
        raise HTTPException(status_code=404, detail="Ο λογαριασμός δεν βρέθηκε.")
    security_log.event("user_data_exported", actor=user["email"], user=user["email"])
    return data_export_response(data, user["email"])
