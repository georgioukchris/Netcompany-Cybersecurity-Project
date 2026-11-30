"""Sign-in, sign-out, password reset / invitation acceptance."""
import os

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

import auth
import security_log
from api.deps import check_same_origin, client_ip, session_user_from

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
    if not (path.startswith("/app") or path.startswith("/admin")):
        return default
    return path


def with_session(response: Response, request: Request, token: str, max_age: int) -> Response:
    # Secure when served over HTTPS, when forced, or when the public URL is HTTPS (TLS terminated
    # by a reverse proxy whose X-Forwarded-Proto is not trusted by uvicorn).
    secure = (request.url.scheme == "https" or os.getenv("COOKIE_SECURE", "").lower() == "true"
              or os.getenv("PUBLIC_BASE_URL", "").lower().startswith("https://"))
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
    if auth.login_by_email.blocked(email) or auth.login_by_ip.blocked(ip):
        security_log.event("login_throttled", user=email, ip=ip)
        raise HTTPException(status_code=429, detail="Πολλές αποτυχημένες προσπάθειες. Δοκίμασε ξανά σε 15 λεπτά.")
    user = auth.get_user_by_email(email)
    ok = auth.verify_password(body.password, user["password_hash"] if user else None)
    if not ok or user is None or user["disabled"]:
        auth.login_by_email.hit(email)
        auth.login_by_ip.hit(ip)
        security_log.event("login_failed", user=email, ip=ip)
        # Same message whether the email exists, the password is wrong or the account is disabled.
        raise HTTPException(status_code=401, detail="Λάθος email ή κωδικός.")
    auth.login_by_email.clear(email)
    token, max_age = auth.create_session(user["id"], body.remember)
    security_log.event("login_ok", user=email, ip=ip)
    payload = {"user": auth.public_user(user), "redirect": safe_next(body.next, user)}
    return with_session(JSONResponse(payload), request, token, max_age)


@router.post("/api/auth/logout")
def auth_logout(request: Request):
    check_same_origin(request)
    auth.delete_session(request.cookies.get(auth.SESSION_COOKIE))
    response = JSONResponse({"ok": True})
    response.delete_cookie(auth.SESSION_COOKIE, path="/")
    return response


@router.get("/api/auth/me")
def auth_me(request: Request):
    user = session_user_from(request)
    if user is None:
        return {"user": None}          # not signed in (the public pages ask this on every load)
    return {"user": {"id": user["id"], "email": user["email"], "name": user["display_name"], "role": user["role"]}}


@router.post("/api/auth/reset")
def auth_reset(body: ResetRequest, request: Request):
    check_same_origin(request)
    if (problem := auth.password_problem(body.password)):
        raise HTTPException(status_code=422, detail=problem)
    link = auth.consume_reset(body.token)
    if link is None:
        raise HTTPException(status_code=400, detail="Ο σύνδεσμος δεν είναι έγκυρος ή έχει λήξει. Ζήτησε νέο.")
    user_id = link["user_id"]
    auth.set_password(user_id, body.password)
    auth.delete_user_sessions(user_id)          # sign out everywhere
    if link["purpose"] == "invite":
        user = auth.get_user(user_id)
        if user:
            auth.log_activity(user["email"], "ACTIVATE", user["email"], "ενεργοποίηση από πρόσκληση")
        return {"ok": True, "message": "Ο λογαριασμός σου ενεργοποιήθηκε. Συνδέσου με τον κωδικό που όρισες."}
    return {"ok": True, "message": "Ο κωδικός άλλαξε. Συνδέσου με τον νέο κωδικό."}
