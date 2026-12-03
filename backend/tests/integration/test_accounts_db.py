"""Accounts against a real PostgreSQL and the real HTTP stack: password sign-in (real scrypt, no
fakes), lock-out, reset / invitation links, the "one active admin" rule under concurrency,
start-up accounts from .env, GDPR erasure and export."""
import threading

import pytest

from integration.helpers import STRONG_PASSWORD, unique_email

pytest.importorskip("psycopg")
from identity import auth
from core import database

pytestmark = pytest.mark.usefixtures("real_database")


def scalar(sql, params=()):
    with database.get_connection() as conn:
        return next(iter(conn.execute(sql, params).fetchone().values()))


# ------------------------------------------------------------------ sign-in over HTTP
def test_sign_in_me_and_sign_out(api):
    """Real password check (scrypt) and session cookie, end to end.
    Expected: wrong password 401 (same message as an unknown e-mail); right one 200; /me knows the user;
    after logout the cookie no longer works"""
    user = api.new_user()
    wrong = api.post("/api/auth/login", json={"email": user["email"], "password": "Wrong-Passw0rd!!"})
    unknown = api.post("/api/auth/login", json={"email": unique_email(), "password": "Wrong-Passw0rd!!"})
    assert wrong.status_code == unknown.status_code == 401 and wrong.json() == unknown.json()
    me = api.sign_in(user["email"])
    assert me.get("/api/auth/me").json()["user"]["email"] == user["email"]
    assert me.post("/api/auth/logout").status_code == 200
    assert me.get("/api/auth/me").json()["user"] is None


def test_disabled_account_cannot_sign_in_and_is_signed_out(api):
    """Expected: an open session stops working when the account is disabled; sign-in then 401"""
    user = api.new_user()
    me = api.sign_in(user["email"])
    auth.update_user(user["id"], disabled=True)
    assert me.get("/api/auth/me").json()["user"] is None
    r = api.post("/api/auth/login", json={"email": user["email"], "password": STRONG_PASSWORD})
    assert r.status_code == 401


def test_five_wrong_passwords_lock_the_pair(api):
    """Expected: after 5 wrong passwords even the right one is refused (429) from that client"""
    user = api.new_user()
    for _ in range(5):
        assert api.post("/api/auth/login", json={"email": user["email"], "password": "Wrong-Passw0rd!!"}).status_code == 401
    r = api.post("/api/auth/login", json={"email": user["email"], "password": STRONG_PASSWORD})
    assert r.status_code == 429


def test_stored_hash_is_scrypt_and_never_the_password():
    """Expected: scrypt$... with a per-user salt; the same password gives different hashes"""
    a, b = auth.create_user(unique_email(), "A", "user", STRONG_PASSWORD), auth.create_user(unique_email(), "B", "user", STRONG_PASSWORD)
    ha = scalar("SELECT password_hash FROM app_users WHERE id = %s", (a["id"],))
    hb = scalar("SELECT password_hash FROM app_users WHERE id = %s", (b["id"],))
    assert ha.startswith("scrypt$") and ha != hb and STRONG_PASSWORD not in ha
    assert auth.verify_password(STRONG_PASSWORD, ha) and not auth.verify_password("x" + STRONG_PASSWORD, ha)


# ------------------------------------------------------------------ reset / invitation links
def reset(api, token, password):
    return api.post("/api/auth/reset", json={"token": token, "password": password})


def test_reset_link_is_single_use_and_signs_out_everywhere(api):
    """Expected: weak password refused without using the link; strong one works once; every session
    ended; old password no longer works; the link cannot be used again"""
    user = api.new_user()
    session = api.sign_in(user["email"])
    token = auth.create_reset(user["id"], "reset")
    assert reset(api, token, "short").status_code == 422
    new_password = "Another-Strong-Passw0rd"
    assert reset(api, token, new_password).status_code == 200
    assert session.get("/api/auth/me").json()["user"] is None
    assert api.post("/api/auth/login", json={"email": user["email"], "password": STRONG_PASSWORD}).status_code == 401
    api.sign_in(user["email"], new_password)
    assert reset(api, token, "Yet-Another-Passw0rd!").status_code == 400


def test_new_link_cancels_the_old_one_and_links_expire(api):
    """Expected: only the newest unused link of an account works; an expired one is refused"""
    user = api.new_user()
    first = auth.create_reset(user["id"], "reset")
    second = auth.create_reset(user["id"], "reset")
    assert reset(api, first, "Another-Strong-Passw0rd").status_code == 400
    with database.get_connection() as conn:
        conn.execute("UPDATE password_resets SET expires_at = NOW() - INTERVAL '1 minute' WHERE token_hash = %s",
                     (auth.token_hash(second),))
    assert reset(api, second, "Another-Strong-Passw0rd").status_code == 400


def test_invitation_flow(api):
    """An admin invites (no SMTP: the link is returned once), the person sets a password and signs in.
    Expected: invited -> active; ACTIVATE in the history"""
    admin = api.admin()
    email = unique_email("invitee")
    created = admin.post("/api/admin/users", json={"email": email, "name": "Νέος", "role": "user"}).json()
    token = created["invite_link"].split("#invite=")[1]
    listed = {u["email"]: u for u in admin.get("/api/admin/users").json()["users"]}
    assert listed[email]["status"] == "invited"
    assert reset(api, token, "Invited-Strong-Passw0rd").status_code == 200
    api.sign_in(email, "Invited-Strong-Passw0rd")
    actions = [a["action"] for a in auth.recent_activity(50) if a["target_email"] == email]
    assert {"CREATE", "INVITE", "ACTIVATE"} <= set(actions)


# ------------------------------------------------------------------ the last active admin
def test_last_admin_rule_is_enforced_by_the_database():
    """Even without the route's own check (another caller, a race), the database refuses.
    Expected: LastAdminError for demoting / disabling / deleting the only active admin; nothing changed"""
    with database.get_connection() as conn:          # isolate: only one active admin in the table
        conn.execute("UPDATE app_users SET disabled = TRUE WHERE role = 'admin'")
    only = auth.create_user(unique_email("only"), "Only", "admin", None)
    for change in ({"role": "user"}, {"disabled": True}):
        with pytest.raises(auth.LastAdminError):
            auth.update_user(only["id"], **change)
    with pytest.raises(auth.LastAdminError):
        auth.delete_user(only["id"])
    assert auth.get_user(only["id"])["role"] == "admin"
    auth.update_user(only["id"], name="Renamed")       # other changes are fine
    assert auth.get_user(only["id"])["display_name"] == "Renamed"


def test_two_admins_demoting_each_other_at_once_leave_one_admin():
    """Two concurrent demotions: the row locks serialise them, so exactly one succeeds.
    Expected: one LastAdminError, one active admin left"""
    with database.get_connection() as conn:
        conn.execute("UPDATE app_users SET disabled = TRUE WHERE role = 'admin'")
    a = auth.create_user(unique_email("a"), "A", "admin", None)
    b = auth.create_user(unique_email("b"), "B", "admin", None)
    errors, start = [], threading.Barrier(2)

    def demote(uid):
        start.wait()
        try:
            auth.update_user(uid, role="user")
        except auth.LastAdminError as exc:
            errors.append(exc)

    threads = [threading.Thread(target=demote, args=(u["id"],)) for u in (a, b)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert len(errors) == 1
    assert scalar("SELECT COUNT(*) FROM app_users WHERE role = 'admin' AND NOT disabled") == 1


# ------------------------------------------------------------------ start-up accounts (.env)
def test_bootstrap_creates_accounts_once_and_never_overwrites(monkeypatch):
    """Expected: demo user and admin created; weak password refused; a second run changes nothing"""
    admin_email, demo_email, weak_email = unique_email("boot-admin"), unique_email("boot-demo"), unique_email("weak")
    monkeypatch.setenv("ADMIN_EMAIL", admin_email)
    monkeypatch.setenv("ADMIN_PASSWORD", STRONG_PASSWORD)
    monkeypatch.setenv("DEMO_USER_EMAIL", demo_email)
    monkeypatch.setenv("DEMO_USER_PASSWORD", STRONG_PASSWORD)
    auth.bootstrap_users()
    admin, demo = auth.get_user_by_email(admin_email), auth.get_user_by_email(demo_email)
    assert admin["role"] == "admin" and demo["role"] == "user"
    stored = scalar("SELECT password_hash FROM app_users WHERE id = %s", (admin["id"],))
    monkeypatch.setenv("ADMIN_PASSWORD", "Changed-Passw0rd-Later")
    auth.bootstrap_users()
    assert scalar("SELECT password_hash FROM app_users WHERE id = %s", (admin["id"],)) == stored
    monkeypatch.setenv("DEMO_USER_EMAIL", weak_email)
    monkeypatch.setenv("DEMO_USER_PASSWORD", "test")
    auth.bootstrap_users()
    assert auth.get_user_by_email(weak_email) is None


def test_first_admin_is_promoted_only_while_there_is_none(monkeypatch):
    """ADMIN_EMAIL names an existing user: promoted only if no active admin exists, never with a
    weak configured password; with no password in .env the account keeps its own.
    Expected: not promoted while an admin exists or with ADMIN_PASSWORD=test; promoted otherwise"""
    user = auth.create_user(unique_email("first"), "First", "user", STRONG_PASSWORD)
    monkeypatch.setenv("ADMIN_EMAIL", user["email"])
    monkeypatch.delenv("ADMIN_PASSWORD", raising=False)
    monkeypatch.delenv("DEMO_USER_EMAIL", raising=False)
    auth.create_user(unique_email("existing"), "Existing", "admin", None)
    auth.ensure_first_admin()
    assert auth.get_user(user["id"])["role"] == "user"
    with database.get_connection() as conn:
        conn.execute("UPDATE app_users SET disabled = TRUE WHERE role = 'admin'")
    monkeypatch.setenv("ADMIN_PASSWORD", "test")
    auth.ensure_first_admin()
    assert auth.get_user(user["id"])["role"] == "user"
    monkeypatch.delenv("ADMIN_PASSWORD")
    auth.ensure_first_admin()
    assert auth.get_user(user["id"])["role"] == "admin"


# ------------------------------------------------------------------ GDPR
def test_export_and_erasure_of_one_person(api):
    """Expected: the export holds the account, sessions and history; after deletion the e-mail is in
    no table, the history keeps an anonymous label, sessions / links are gone (cascade)"""
    admin = api.admin()
    user = api.new_user()
    api.sign_in(user["email"])
    auth.create_reset(user["id"], "reset")
    database.save_incident(user["email"], "chatgpt", "BLOCK", "HIGH", [{"type": "EMAIL", "count": 1}])
    data = admin.get(f"/api/admin/users/{user['id']}/export").json()
    assert data["account"]["email"] == user["email"] and data["sessions"] and data["incidents"]
    r = admin.delete(f"/api/admin/users/{user['id']}")
    assert r.status_code == 200 and r.json()["erased_as"].startswith("deleted-user:")
    for table, column in auth.EMAIL_COLUMNS:
        assert scalar(f"SELECT COUNT(*) FROM {table} WHERE {column} = %s", (user["email"],)) == 0, (table, column)  # noqa: S608
    for table in ("user_sessions", "password_resets"):
        assert scalar(f"SELECT COUNT(*) FROM {table} WHERE user_id = %s", (user["id"],)) == 0  # noqa: S608
    assert admin.get(f"/api/admin/users/{user['id']}/export").status_code == 404


def test_admin_cannot_remove_own_access_or_delete_self(api):
    """Expected: 409 for demoting, disabling or deleting yourself"""
    admin = api.admin()
    me = admin.get("/api/auth/me").json()["user"]["id"]
    assert admin.patch(f"/api/admin/users/{me}", json={"role": "user"}).status_code == 409
    assert admin.patch(f"/api/admin/users/{me}", json={"disabled": True}).status_code == 409
    assert admin.delete(f"/api/admin/users/{me}").status_code == 409


def test_users_cannot_use_admin_routes(api):
    """Expected: a signed-in user gets 403 from every admin route tried"""
    user = api.sign_in(api.new_user()["email"])
    for path in ("/api/admin/users", "/api/admin/incidents", "/api/admin/installs", "/api/admin/security-audit"):
        assert user.get(path).status_code == 403, path
