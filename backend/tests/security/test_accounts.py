# ruff: noqa: F811  (pytest fixture "db" imported from test_api_endpoints)
"""Accounts and sessions: admin sessions bound to MFA, idle timeout, no long "remember me" for
admins, lockout per account+IP, forgot password, self-service password change, worker guard."""
import pytest
from starlette.requests import Request

from security.test_api_endpoints import db, expect_status, req  # noqa: F401
import auth
import config_check
import mfa
from api import routes_account, routes_auth

GOOD_PW = "Correct-Horse-9"
NEW_PW = "Brand-New-Passw0rd"


# ------------------------------------------------------------------ session validity
class SessionConn:
    def __init__(self, row):
        self.row, self.sql = row, []
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def execute(self, sql, params=()):
        self.sql.append(sql.split()[0])
        row = dict(self.row) if self.row and sql.lstrip().startswith("SELECT") else None
        return type("R", (), {"fetchone": staticmethod(lambda: row)})()


@pytest.mark.parametrize("case", [
    {"role": "admin", "mfa": True, "idle": False, "required": "required", "ok": True, "desc": "admin, MFA, active"},
    {"role": "admin", "mfa": True, "idle": True, "required": "required", "ok": False, "desc": "admin idle too long"},
    {"role": "admin", "mfa": False, "idle": False, "required": "required", "ok": False, "desc": "admin session without MFA"},
    {"role": "admin", "mfa": False, "idle": False, "required": "optional", "ok": True, "desc": "no MFA, optional mode"},
    {"role": "user", "mfa": False, "idle": True, "required": "required", "ok": True, "desc": "users have no idle limit"},
])
def test_admin_sessions_need_mfa_and_activity(monkeypatch, case):
    """Admin sessions end when idle (ADMIN_IDLE_MINUTES) and, with ADMIN_MFA=required, are valid
    only if the sign-in passed the second step (older sessions must sign in again).
    Expected: user or None; an ended session is deleted"""
    conn = SessionConn({"id": 1, "email": "a@x.gr", "display_name": "A", "role": case["role"], "mfa": case["mfa"],
                        "stale": False, "idle": case["idle"]})
    monkeypatch.setattr(auth, "get_connection", lambda: conn)
    monkeypatch.setenv("ADMIN_MFA", case["required"])
    user = auth.session_user("t" * 43)
    assert (user is not None) == case["ok"]
    assert ("DELETE" in conn.sql) == (not case["ok"])


def test_admins_get_no_long_remember_me(monkeypatch):
    calls = []

    class Conn(SessionConn):
        def execute(self, sql, params=()):
            calls.append(params)
            return super().execute(sql, params)
    monkeypatch.setattr(auth, "get_connection", lambda: Conn(None))
    monkeypatch.setattr(auth, "touch_login", lambda uid: None)
    assert auth.create_session(1, True, role="admin")[1] == auth.SESSION_HOURS * 3600
    assert auth.create_session(2, True, role="user")[1] == auth.REMEMBER_DAYS * 86400
    auth.create_session(1, False, mfa=True, role="admin")
    assert calls[-2][-1] is True                                       # mfa flag stored


def test_idle_minutes_are_bounded(monkeypatch):
    for raw, expected in (("30", 1800), ("1", 300), ("100000", 480 * 60), ("x", 1800)):
        monkeypatch.setenv("ADMIN_IDLE_MINUTES", raw)
        assert auth.admin_idle_seconds() == expected


# ------------------------------------------------------------------ lockout
def from_ip(ip, **kw):
    r = req(**kw)
    scope = dict(r.scope)
    scope["client"] = (ip, 5000)
    return Request(scope)


@pytest.fixture
def accounts(db, monkeypatch):
    users = {"admin@example.com": {"id": 1, "email": "admin@example.com", "display_name": "Admin", "role": "admin",
                                   "disabled": False, "password_hash": "h", "has_password": True}}
    passwords = {1: GOOD_PW}
    monkeypatch.setattr(auth, "get_user_by_email", lambda e: users.get(e))
    monkeypatch.setattr(auth, "verify_password", lambda pw, h: h == "h" and pw == passwords[1])
    monkeypatch.setattr(auth, "set_password", lambda uid, pw: passwords.__setitem__(uid, pw))
    monkeypatch.setattr(auth, "create_session", lambda uid, remember, mfa=False, role=None: ("s", 3600))
    monkeypatch.setattr(auth, "log_activity", lambda *a: None)
    monkeypatch.setattr(mfa, "is_enabled", lambda uid: False)
    monkeypatch.setenv("ADMIN_MFA", "optional")
    for name, limit, window in (("login_by_pair", 5, 900), ("login_by_email", 50, 900), ("login_by_ip", 30, 900),
                                ("reset_by_email", 3, 3600), ("reset_by_ip", 20, 900)):
        monkeypatch.setattr(auth, name, auth.RateLimiter(limit, window))
    return {"users": users, "passwords": passwords}


def login(ip, pw):
    return routes_auth.auth_login(routes_auth.LoginRequest(email="admin@example.com", password=pw),
                                  from_ip(ip, path="/api/auth/login"))


def test_wrong_passwords_from_one_ip_do_not_lock_the_admin_out_elsewhere(accounts):
    """5 wrong passwords lock that account only from that IP; the real admin elsewhere still signs in.
    Expected: 429 for the attacker's IP, 200 from another IP"""
    for _ in range(5):
        expect_status(lambda: login("203.0.113.9", "wrong"), 401)
    expect_status(lambda: login("203.0.113.9", GOOD_PW), 429)
    assert login("198.51.100.7", GOOD_PW).status_code == 200


def test_distributed_guessing_still_hits_the_account_limit(accounts):
    for i in range(50):
        expect_status(lambda i=i: login(f"203.0.113.{i}", "wrong"), 401)
    expect_status(lambda: login("198.51.100.7", GOOD_PW), 429)


# ------------------------------------------------------------------ forgot password
def forgot(email="admin@example.com", ip="198.51.100.7"):
    return routes_auth.auth_forgot(routes_auth.ForgotRequest(email=email), from_ip(ip, path="/api/auth/forgot"))


def test_forgot_password_sends_a_one_time_link(accounts, monkeypatch):
    """Same answer for known and unknown e-mails; a link only for an active account; at most 3 an hour.
    Expected: one mail with /login/#reset=, identical answers, throttled silently"""
    mails = []
    monkeypatch.setattr(auth, "mail_configured", lambda: True)
    monkeypatch.setattr(auth, "create_reset", lambda uid, purpose: f"tok-{purpose}")
    monkeypatch.setattr(auth, "send_mail", lambda to, subject, body: mails.append((to, body)) or True)
    known, unknown = forgot(), forgot("nobody@example.com")
    assert known == unknown and "30 λεπτά" in known["message"]
    assert len(mails) == 1 and "/login/#reset=tok-reset" in mails[0][1]
    forgot(); forgot(); forgot()
    assert len(mails) == 3                                              # 3 per account per hour
    accounts["users"]["admin@example.com"]["disabled"] = True
    monkeypatch.setattr(auth, "reset_by_email", auth.RateLimiter(3, 3600))
    forgot()
    assert len(mails) == 3                                              # disabled: nothing sent


def test_forgot_password_without_smtp_is_refused(accounts, monkeypatch):
    monkeypatch.setattr(auth, "mail_configured", lambda: False)
    expect_status(forgot, 409)


# ------------------------------------------------------------------ change own password
def change(monkeypatch, current, new, code=None, mfa_on=False):
    monkeypatch.setattr(routes_account, "session_user_from", lambda request: {"id": 1, "email": "admin@example.com",
                                                                            "display_name": "Admin", "role": "admin"})
    monkeypatch.setattr(mfa, "is_enabled", lambda uid: mfa_on)
    monkeypatch.setattr(mfa, "verify", lambda uid, c: "totp" if c == "123456" else None)
    body = routes_account.PasswordChangeRequest(current_password=current, new_password=new, code=code)
    return routes_account.change_password(body, req(path="/api/auth/password", cookie="mine"))


def test_change_password(accounts, monkeypatch):
    """Needs the current password (and the MFA code when on); signs out every other session.
    Expected: 400 wrong current / missing code, 422 weak or unchanged, ok otherwise"""
    ended = []
    monkeypatch.setattr(auth, "delete_other_sessions", lambda uid, keep: ended.append((uid, keep)))
    expect_status(lambda: change(monkeypatch, "wrong", NEW_PW), 400)
    expect_status(lambda: change(monkeypatch, GOOD_PW, NEW_PW, mfa_on=True), 400)
    expect_status(lambda: change(monkeypatch, GOOD_PW, "short"), 422)
    expect_status(lambda: change(monkeypatch, GOOD_PW, GOOD_PW), 422)
    assert change(monkeypatch, GOOD_PW, NEW_PW, code="123456", mfa_on=True) == {"ok": True}
    assert accounts["passwords"][1] == NEW_PW and ended == [(1, "mine")]


# ------------------------------------------------------------------ worker guard
@pytest.mark.parametrize("case", [
    {"v": "1", "state": "", "ok": True, "desc": "one worker, memory state"},
    {"v": "4", "state": "", "ok": False, "desc": "four workers, memory state"},
    {"v": "4", "state": "postgres", "ok": True, "desc": "four workers, shared state in PostgreSQL"},
    {"v": "1", "state": "redis", "ok": False, "desc": "unknown state backend"},
])
def test_several_workers_need_the_shared_state(case):
    problems = config_check.validate_environment({"POSTGRES_PASSWORD": "Xk3vR9pLm2QwT7zN8bYc4HdJ6sF1aE5u",
                                                  "DATA_ENCRYPTION_KEY": "Pq7wR2nX9vL4mK8tY3bZ6cH1dJ5sF0aG",
                                                  "WEB_CONCURRENCY": case["v"], "STATE_BACKEND": case["state"]})
    assert (not problems) == case["ok"], problems


def test_sign_in_upgrades_a_legacy_password_hash(accounts, monkeypatch):
    """Audit finding AUTH-01: an account whose hash has the old scrypt cost gets a new hash at its next
    successful sign-in (the password is only known then). A wrong password changes nothing.
    Expected: set_password called once, with the same password, only after a correct sign-in"""
    monkeypatch.setattr(auth, "verify_password", lambda pw, h: pw == GOOD_PW)
    monkeypatch.setattr(auth, "needs_rehash", lambda h: True)
    upgraded = []
    monkeypatch.setattr(auth, "set_password", lambda uid, pw: upgraded.append((uid, pw)))
    expect_status(lambda: login("10.0.0.5", GOOD_PW + "x"), 401)
    assert upgraded == []
    login("10.0.0.5", GOOD_PW)
    assert upgraded == [(1, GOOD_PW)]
