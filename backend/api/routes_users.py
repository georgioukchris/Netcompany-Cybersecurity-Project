"""Admin console: user accounts and invitations."""
import json
import re
from datetime import datetime, UTC

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field, field_validator

from identity import auth
from observability import security_log
from api.deps import admin_actor, base_url, require_admin

router = APIRouter()


# ============================ Users (Admin Console → Χρήστες) ============================
NAME_BAD = re.compile(r"[<>\x00-\x1f\x7f]")


class UserCreateRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    name: str = Field(default="", max_length=80)
    role: str = Field(default="user")

    @field_validator("email")
    @classmethod
    def valid_user_email(cls, value):
        value = auth.normalize_email(value)
        if not auth.valid_email(value):
            raise ValueError("Μη έγκυρο email.")
        return value

    @field_validator("name")
    @classmethod
    def valid_user_name(cls, value):
        value = value.strip()
        if NAME_BAD.search(value):
            raise ValueError("Το όνομα περιέχει μη επιτρεπτούς χαρακτήρες.")
        return value

    @field_validator("role")
    @classmethod
    def valid_user_role(cls, value):
        if value not in ("user", "admin"):
            raise ValueError("Ο ρόλος πρέπει να είναι user ή admin.")
        return value


class UserUpdateRequest(BaseModel):
    role: str | None = None
    disabled: bool | None = None
    name: str | None = Field(default=None, max_length=80)

    @field_validator("role")
    @classmethod
    def valid_update_role(cls, value):
        if value is not None and value not in ("user", "admin"):
            raise ValueError("Ο ρόλος πρέπει να είναι user ή admin.")
        return value

    @field_validator("name")
    @classmethod
    def valid_update_name(cls, value):
        if value is None:
            return value
        value = value.strip()
        if not value or NAME_BAD.search(value):
            raise ValueError("Μη έγκυρο όνομα.")
        return value


ROLE_EL = {"admin": "Διαχειριστής", "user": "Χρήστης"}


def send_invitation(request: Request, user: dict, actor: str) -> dict:
    token = auth.create_reset(user["id"], "invite")
    link = f"{base_url(request)}/login/#invite={token}"
    text = (f"Γεια σου {user['display_name']},\n\nΣε προσκάλεσαν στο NexGuard ως {ROLE_EL[user['role']]}.\n"
            f"Όρισε τον κωδικό σου μέσα σε {auth.INVITE_HOURS} ώρες:\n\n{link}\n\n"
            "— NexGuard")
    sent = auth.send_mail(user["email"], "NexGuard · Πρόσκληση στην πλατφόρμα", text)
    auth.log_activity(actor, "INVITE", user["email"], "email πρόσκλησης" if sent else "σύνδεσμος πρόσκλησης (χωρίς email)")
    # Without SMTP the admin gets the link to pass on; with SMTP it travels only by email.
    return {"invite_sent": sent, "invite_link": None if sent else link, "invite_hours": auth.INVITE_HOURS}


def user_view(u: dict) -> dict:
    status = "disabled" if u["disabled"] else ("active" if u["has_password"] else "invited")
    return {"id": u["id"], "email": u["email"], "name": u["name"], "role": u["role"], "status": status,
            "password": u["has_password"], "created_at": u["created_at"],
            "last_login_at": u["last_login_at"], "invite_expires_at": u["invite_expires_at"],
            "active_sessions": int(u["active_sessions"] or 0), "mfa": bool(u.get("mfa"))}


@router.get("/api/admin/users", dependencies=[Depends(require_admin)])
def admin_users(request: Request):
    _, me_id = admin_actor(request)
    return {"users": [user_view(u) for u in auth.list_users()], "activity": auth.recent_activity(30),
            "me": me_id, "mail_configured": auth.mail_configured(), "invite_hours": auth.INVITE_HOURS}


@router.post("/api/admin/users", dependencies=[Depends(require_admin)])
def admin_create_user(body: UserCreateRequest, request: Request):
    actor, _ = admin_actor(request)
    if auth.get_user_by_email(body.email):
        raise HTTPException(status_code=409, detail="Υπάρχει ήδη λογαριασμός με αυτό το email.")
    try:
        user = auth.create_user(body.email, body.name or body.email.split("@")[0], body.role, None)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    auth.log_activity(actor, "CREATE", user["email"], ROLE_EL[user["role"]])
    return {"user": {"id": user["id"], "email": user["email"], "name": user["display_name"], "role": user["role"]},
            **send_invitation(request, user, actor)}


def _target(user_id: int) -> dict:
    user = auth.get_user(user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="Ο λογαριασμός δεν βρέθηκε.")
    return user


@router.patch("/api/admin/users/{user_id}", dependencies=[Depends(require_admin)])
def admin_update_user(user_id: int, body: UserUpdateRequest, request: Request):
    actor, me_id = admin_actor(request)
    user = _target(user_id)
    loses_admin = user["role"] == "admin" and not user["disabled"] and (
        (body.role is not None and body.role != "admin") or body.disabled is True)
    if loses_admin and user_id == me_id:
        raise HTTPException(status_code=409, detail="Δεν μπορείς να αφαιρέσεις τη δική σου πρόσβαση διαχειριστή.")
    if loses_admin and auth.active_admins_except(user_id) == 0:
        raise HTTPException(status_code=409, detail="Πρέπει να μείνει τουλάχιστον ένας ενεργός διαχειριστής.")
    try:
        auth.update_user(user_id, body.role, body.disabled, body.name)   # the database re-checks the last admin
    except auth.LastAdminError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if body.role is not None and body.role != user["role"]:
        auth.log_activity(actor, "ROLE", user["email"], f"{ROLE_EL[user['role']]} → {ROLE_EL[body.role]}")
        auth.delete_user_sessions(user_id)          # privilege change: sign in again with the new role
    if body.disabled is not None and body.disabled != user["disabled"]:
        auth.log_activity(actor, "DISABLE" if body.disabled else "ENABLE", user["email"])
        if body.disabled:
            auth.delete_user_sessions(user_id)      # signed out immediately
    if body.name is not None and body.name != user["display_name"]:
        auth.log_activity(actor, "RENAME", user["email"], body.name)
    return {"ok": True}


@router.post("/api/admin/users/{user_id}/invite", dependencies=[Depends(require_admin)])
def admin_reinvite_user(user_id: int, request: Request):
    """New invitation link (also usable as an admin-initiated password reset). Old links stop working."""
    actor, _ = admin_actor(request)
    user = _target(user_id)
    if user["disabled"]:
        raise HTTPException(status_code=409, detail="Ο λογαριασμός είναι απενεργοποιημένος.")
    return send_invitation(request, user, actor)


@router.delete("/api/admin/users/{user_id}", dependencies=[Depends(require_admin)])
def admin_delete_user(user_id: int, request: Request):
    actor, me_id = admin_actor(request)
    user = _target(user_id)
    if user_id == me_id:
        raise HTTPException(status_code=409, detail="Δεν μπορείς να διαγράψεις τον δικό σου λογαριασμό.")
    if user["role"] == "admin" and not user["disabled"] and auth.active_admins_except(user_id) == 0:
        raise HTTPException(status_code=409, detail="Πρέπει να μείνει τουλάχιστον ένας ενεργός διαχειριστής.")
    try:
        label = auth.delete_user(user_id)
    except auth.LastAdminError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    # The e-mail is gone everywhere (GDPR erasure); the history names the anonymised label.
    auth.log_activity(actor, "DELETE", label or "deleted-user", ROLE_EL[user["role"]])
    security_log.event("user_deleted", actor=actor, user=label)
    return {"ok": True, "erased_as": label}


def data_export_response(data: dict, email: str) -> Response:
    stamp = datetime.now(UTC).strftime("%Y%m%d")
    safe = "".join(ch if ch.isalnum() else "_" for ch in email.split("@")[0])[:40] or "user"
    return Response(json.dumps(data, ensure_ascii=False, indent=2, default=str), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="nexguard-data-{safe}-{stamp}.json"',
                             "Cache-Control": "no-store"})


@router.get("/api/admin/users/{user_id}/export", dependencies=[Depends(require_admin)])
def admin_export_user(user_id: int, request: Request):
    """Right of access / portability (GDPR Art. 15, 20): everything kept about this user, as JSON."""
    actor, _ = admin_actor(request)
    data = auth.export_user_data(user_id)
    if data is None:
        raise HTTPException(status_code=404, detail="Ο χρήστης δεν βρέθηκε.")
    auth.log_activity(actor, "EXPORT", data["account"]["email"], "εξαγωγή δεδομένων (GDPR)")
    security_log.event("user_data_exported", actor=actor, user=data["account"]["email"])
    return data_export_response(data, data["account"]["email"])
