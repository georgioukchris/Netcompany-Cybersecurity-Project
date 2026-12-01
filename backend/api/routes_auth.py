"""Sign-in, sign-out, password reset / invitation acceptance."""
import logging
import os

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

import auth
import mfa
import security_log
from api.deps import base_url, check_same_origin, client_ip, session_user_from

logger = logging.getLogger("ai_shield")
router = APIRouter()


# =============================== Accounts (/login) ===============================
class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=200)
    remember: bool = False
    next: str | None = Field(default=None, max_length=200)


class ResetRequest(BaseModel):
    token: str = Field(min_length=20, max_length=100)
    password: str = Field(min_length=1, max_length=200)


def safe_next(path: str | None, user: dict | None = None) -> str:
    """Only same-site relative paths (no open redirect); default by role."""
    default = "/admin/" if user and user["role"] == "admin" else "/app/"
    if not path or not path.startswith("/") or path.startswith("//") or "\\" in path or "://" in path:
        return default
    if path.startswith("/admin") and user and user["role"] != "admin":
        return "/app/"
    if not path.startswith(("/app", "/admin")):
        return default
    return path


def with_session(response: Response, request: Request, token: str, max_age: int) -> Response:
    # Secure when served over HTTPS, when forced, or when the public URL is HTTPS (TLS terminated
    # by a reverse proxy whose X-Forwarded-Proto is not trusted by uvicorn).
    secure = (request.url.scheme == "https" or os.getenv("COOKIE_SECURE", "").lower() == "true"
              or os.getenv("PUBLIC_BASE_URL", "").lower().startswith("https://")
              or auth.SESSION_COOKIE.startswith("__Host-"))
    response.set_cookie(auth.SESSION_COOKIE, token, max_age=max_age, httponly=True,
                        samesite="lax", secure=secure, path="/")
    return response


@router.get("/api/auth/config")
def auth_config():
    """What the login page can offer (no secrets)."""
    return {"password_reset_email": auth.mail_configured(), "password_min": auth.PASSWORD_MIN}


@router.post("/api/auth/login")
def auth_login(body: LoginRequest, request: Request):
    check_same_origin(request)
    email, ip = auth.normalize_email(body.email), client_ip(request)
    if auth.login_blocked(email, ip):
        security_log.event("login_throttled", user=email, ip=ip)
        raise HTTPException(status_code=429, detail="Πολλές αποτυχημένες προσπάθειες. Δοκίμασε ξανά σε 15 λεπτά.")
    user = auth.get_user_by_email(email)
    ok = auth.verify_password(body.password, user["password_hash"] if user else None)
    if not ok or user is None or user["disabled"]:
        auth.login_failed(email, ip)
        security_log.event("login_failed", user=email, ip=ip)
        # Same message whether the email exists, the password is wrong or the account is disabled.
        raise HTTPException(status_code=401, detail="Λάθος email ή κωδικός.")
    upgrade_password_hash(user, body.password)
    # Second step: users with MFA, and every admin when ADMIN_MFA=required (set-up at sign-in).
    enabled = mfa.is_enabled(user["id"])
    if enabled or (user["role"] == "admin" and mfa.admin_mfa_required()):
        challenge = mfa.new_challenge(user["id"], body.remember, body.next, setup=not enabled)
        security_log.event("login_password_ok_mfa_pending", user=email, ip=ip, setup=not enabled)
        if enabled:
            return {"mfa": "verify", "mfa_token": challenge}
        secret = mfa.start_setup(user["id"])
        return {"mfa": "setup", "mfa_token": challenge, "secret": secret,
                "otpauth_uri": mfa.otpauth_uri(secret, user["email"])}
    return finish_login(request, user, body.remember, body.next)


def upgrade_password_hash(user: dict, password: str) -> None:
    """A verified password whose hash has an older scrypt cost is re-hashed with the current one
    (the plain password exists only now). A failure is logged; the sign-in itself goes on."""
    if not auth.needs_rehash(user.get("password_hash")):
        return
    try:
        auth.set_password(user["id"], password)
        security_log.event("password_rehashed", user=user["email"])
    except Exception:
        logger.exception("Could not upgrade the password hash")


def finish_login(request: Request, user: dict, remember: bool, next_path: str | None, mfa_passed: bool = False,
                 **extra) -> Response:
    auth.login_succeeded(user["email"], client_ip(request))
    token, max_age = auth.create_session(user["id"], remember, mfa=mfa_passed, role=user["role"])
    security_log.event("login_ok", user=user["email"], ip=client_ip(request))
    payload = {"user": auth.public_user(user), "redirect": safe_next(next_path, user), **extra}
    return with_session(JSONResponse(payload), request, token, max_age)


class MfaLoginRequest(BaseModel):
    mfa_token: str = Field(min_length=20, max_length=100)
    code: str = Field(min_length=6, max_length=20)


@router.post("/api/auth/mfa")
def auth_mfa(body: MfaLoginRequest, request: Request):
    """Second step of the sign-in: the authenticator code (or a recovery code). For an admin who is
    setting MFA up, the first valid code activates it and the recovery codes are returned once."""
    check_same_origin(request)
    challenge = mfa.get_challenge(body.mfa_token)
    if challenge is None:
        raise HTTPException(status_code=401, detail="Η σύνδεση έληξε. Βάλε ξανά email και κωδικό.")
    user = auth.get_user(challenge["user_id"])
    if user is None or user["disabled"] or auth.login_blocked(user["email"], client_ip(request)):
        mfa.end_challenge(body.mfa_token)
        raise HTTPException(status_code=429, detail="Πολλές αποτυχημένες προσπάθειες. Δοκίμασε ξανά σε 15 λεπτά.")
    extra = {}
    if challenge["setup"]:
        codes = mfa.confirm_setup(user["id"], body.code)
        method = "setup" if codes else None
        extra = {"recovery_codes": codes} if codes else {}
        if codes:
            auth.log_activity(user["email"], "MFA", user["email"], "ενεργοποίηση MFA")
    else:
        method = mfa.verify(user["id"], body.code)
    if method is None:
        auth.login_failed(user["email"], client_ip(request))
        security_log.event("login_mfa_failed", user=user["email"], ip=client_ip(request))
        raise HTTPException(status_code=401, detail="Λάθος κωδικός επαλήθευσης.")
    mfa.end_challenge(body.mfa_token)
    security_log.event("login_mfa_ok", user=user["email"], method=method)
    return finish_login(request, user, challenge["remember"], challenge["next"], mfa_passed=True, **extra)


@router.post("/api/auth/logout")
def auth_logout(request: Request):
    check_same_origin(request)
    auth.delete_session(request.cookies.get(auth.SESSION_COOKIE))
    response = JSONResponse({"ok": True})
    response.delete_cookie(auth.SESSION_COOKIE, path="/", secure=auth.SESSION_COOKIE.startswith("__Host-"),
                           httponly=True, samesite="lax")
    return response


@router.get("/api/auth/me")
def auth_me(request: Request):
    user = session_user_from(request)
    if user is None:
        return {"user": None}          # not signed in (the public pages ask this on every load)
    return {"user": {"id": user["id"], "email": user["email"], "name": user["display_name"], "role": user["role"]}}


class ForgotRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)


FORGOT_ANSWER = ("Αν υπάρχει ενεργός λογαριασμός με αυτό το email, στάλθηκε σύνδεσμος για νέο κωδικό. "
                 "Ισχύει 30 λεπτά.")


@router.post("/api/auth/forgot")
def auth_forgot(body: ForgotRequest, request: Request):
    """Forgot password: a one-time link (30 minutes) by e-mail. Same answer whether the account
    exists or not (no account discovery); limited per account and per IP. Needs SMTP; without it
    the login page does not offer this and an admin re-sends an invitation instead.
    MFA is unchanged: after the new password the second step is still required."""
    check_same_origin(request)
    if not auth.mail_configured():
        raise HTTPException(status_code=409, detail="Η επαναφορά με email δεν είναι διαθέσιμη. Ζήτησε από διαχειριστή νέο σύνδεσμο.")
    email, ip = auth.normalize_email(body.email), client_ip(request)
    if auth.reset_by_email.blocked(email) or auth.reset_by_ip.blocked(ip):
        security_log.event("reset_throttled", user=email, ip=ip)
        return {"ok": True, "message": FORGOT_ANSWER}
    auth.reset_by_email.hit(email)
    auth.reset_by_ip.hit(ip)
    user = auth.get_user_by_email(email)
    if user and not user["disabled"] and user["has_password"]:
        token = auth.create_reset(user["id"], "reset")
        link = f"{base_url(request)}/login/#reset={token}"
        auth.send_mail(user["email"], "NexGuard · Νέος κωδικός",
                       f"Γεια σου {user['display_name']},\n\nΖητήθηκε νέος κωδικός για τον λογαριασμό σου στο NexGuard.\n"
                       f"Όρισέ τον μέσα σε {auth.RESET_MINUTES} λεπτά:\n\n{link}\n\n"
                       "Αν δεν το ζήτησες εσύ, αγνόησε αυτό το μήνυμα: ο κωδικός σου δεν αλλάζει.\n\n— NexGuard")
        security_log.event("reset_requested", user=email, ip=ip)
    return {"ok": True, "message": FORGOT_ANSWER}


@router.post("/api/auth/reset")
def auth_reset(body: ResetRequest, request: Request):
    check_same_origin(request)
    if (problem := auth.password_problem(body.password)):
        raise HTTPException(status_code=422, detail=problem)
    # Link used, password set and every session ended: all or nothing.
    link = auth.reset_password(body.token, body.password)
    if link is None:
        raise HTTPException(status_code=400, detail="Ο σύνδεσμος δεν είναι έγκυρος ή έχει λήξει. Ζήτησε νέο.")
    user_id = link["user_id"]
    if link["purpose"] == "invite":
        user = auth.get_user(user_id)
        if user:
            auth.log_activity(user["email"], "ACTIVATE", user["email"], "ενεργοποίηση από πρόσκληση")
        return {"ok": True, "message": "Ο λογαριασμός σου ενεργοποιήθηκε. Συνδέσου με τον κωδικό που όρισες."}
    return {"ok": True, "message": "Ο κωδικός άλλαξε. Συνδέσου με τον νέο κωδικό."}
