# ruff: noqa: F811  (pytest fixture "db" imported from test_api_endpoints)
"""Two-step sign-in (mfa.py, /api/auth/mfa*): TOTP correctness (RFC 6238 vector), replay, recovery
codes, forced set-up for admins, throttling, self-service and admin reset."""
import base64
import json
import time

import pytest

from security.test_api_endpoints import db, expect_status, req  # noqa: F401
import auth  # noqa: E402
import config_check  # noqa: E402
import mfa  # noqa: E402
from api import routes_auth, routes_account  # noqa: E402

RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()


# ------------------------------------------------------------------ TOTP
def test_rfc6238_test_vector():
    """SHA-1 vector of RFC 6238 (T=59 s -> 94287082, 6 digits -> 287082).
    Expected: same codes as the RFC"""
    assert mfa.code_at(RFC_SECRET, 59 // 30) == "287082"
    assert mfa.code_at(RFC_SECRET, 1111111109 // 30) == "081804"
    assert mfa.code_at(RFC_SECRET, 2000000000 // 30) == "279037"


def test_codes_work_once_and_only_near_now():
    now = 1_700_000_000
    step = now // 30
    code = mfa.code_at(RFC_SECRET, step)
    assert mfa.matching_step(RFC_SECRET, code, now) == step
    assert mfa.matching_step(RFC_SECRET, code, now + 30) == step            # clock drift: 1 step
    assert mfa.matching_step(RFC_SECRET, code, now + 90) is None             # too old
    assert mfa.matching_step(RFC_SECRET, code, now, after_step=step) is None  # replay
    assert mfa.matching_step(RFC_SECRET, "12345", now) is None
    assert mfa.matching_step(RFC_SECRET, f"{code[:3]} {code[3:]}", now) == step   # spaces ignored


def test_secret_uri_and_recovery_codes():
    secret = mfa.new_secret()
    assert len(secret) == 32 and mfa.code_at(secret, 1).isdigit()
    uri = mfa.otpauth_uri(secret, "maria@company.gr")
    assert uri.startswith("otpauth://totp/NexGuard%3Amaria%40company.gr?secret=") and "issuer=NexGuard" in uri
    codes = mfa.new_recovery_codes()
    assert len(set(codes)) == 8 and all(len(c) == 9 and c[4] == "-" for c in codes)


@pytest.mark.parametrize("case", [{"v": "required", "ok": True, "desc": "required"}, {"v": "optional", "ok": True, "desc": "optional"},
                                  {"v": "off", "ok": False, "desc": "unknown value"}])
def test_admin_mfa_setting_is_validated(case):
    problems = config_check.validate_environment({"POSTGRES_PASSWORD": "Zq8!" * 10, "ADMIN_MFA": case["v"]})
    assert (not any("ADMIN_MFA" in p for p in problems)) == case["ok"]


# ------------------------------------------------------------------ sign-in flow (storage in memory)
class Store:
    """mfa.py storage functions over a dict (the SQL is covered by tests/integration)."""
    def __init__(self):
        self.rows, self.recovery = {}, {}

    def install(self, mp):
        mp.setattr(mfa, "is_enabled", lambda uid: bool(self.rows.get(uid, {}).get("enabled")))
        mp.setattr(mfa, "status", lambda uid: {"enabled": bool(self.rows.get(uid, {}).get("enabled")),
                                               "recovery_codes_left": len(self.recovery.get(uid, []))})

        def start(uid):
            if self.rows.get(uid, {}).get("enabled"):
                raise ValueError("already_enabled")
            self.rows[uid] = {"secret": mfa.new_secret(), "enabled": False, "last": -1}
            return self.rows[uid]["secret"]

        def confirm(uid, code):
            row = self.rows.get(uid)
            if not row or row["enabled"] or (step := mfa.matching_step(row["secret"], code)) is None:
                return None
            row.update(enabled=True, last=step)
            self.recovery[uid] = mfa.new_recovery_codes()
            return list(self.recovery[uid])

        def verify(uid, code):
            row = self.rows.get(uid)
            if not row or not row["enabled"]:
                return None
            if (step := mfa.matching_step(row["secret"], code, after_step=row["last"])) is not None:
                row["last"] = step
                return "totp"
            if code in self.recovery.get(uid, []):
                self.recovery[uid].remove(code)
                return "recovery"
            return None
        mp.setattr(mfa, "start_setup", start)
        mp.setattr(mfa, "confirm_setup", confirm)
        mp.setattr(mfa, "verify", verify)
        mp.setattr(mfa, "disable", lambda uid: (self.rows.pop(uid, None), self.recovery.pop(uid, None)))

    def code(self, uid, offset=0):
        return mfa.code_at(self.rows[uid]["secret"], int(time.time() // 30) + offset)


ADMIN = {"id": 1, "email": "admin@example.com", "display_name": "Admin", "role": "admin", "disabled": False,
         "password_hash": "x", "has_password": True}
USER = {**ADMIN, "id": 2, "email": "user@example.com", "role": "user"}


@pytest.fixture()
def flow(db, monkeypatch):
    store = Store()
    store.install(monkeypatch)
    users = {u["email"]: u for u in (ADMIN, USER)}
    monkeypatch.setattr(auth, "get_user_by_email", lambda e: users.get(e))
    monkeypatch.setattr(auth, "get_user", lambda uid: next((u for u in users.values() if u["id"] == uid), None))
    monkeypatch.setattr(auth, "verify_password", lambda pw, h: pw == "Correct-Horse-9")
    store.sessions = []
    monkeypatch.setattr(auth, "create_session",
                        lambda uid, remember, mfa=False, role=None: store.sessions.append((uid, remember, mfa, role))
                        or (f"session-{uid}", 3600))
    monkeypatch.setattr(auth, "log_activity", lambda *a: None)
    monkeypatch.setattr(auth, "login_by_pair", auth.RateLimiter(5, 900))
    monkeypatch.setattr(auth, "login_by_email", auth.RateLimiter(50, 900))
    monkeypatch.setattr(auth, "login_by_ip", auth.RateLimiter(30, 900))
    monkeypatch.setattr(mfa, "_challenges", {})
    monkeypatch.delenv("ADMIN_MFA", raising=False)
    return store


def login(email):
    return routes_auth.auth_login(routes_auth.LoginRequest(email=email, password="Correct-Horse-9"),
                                  req(path="/api/auth/login"))


def second_step(token, code):
    return routes_auth.auth_mfa(routes_auth.MfaLoginRequest(mfa_token=token, code=code), req(path="/api/auth/mfa"))


def body(resp):
    return json.loads(resp.body)


def test_admin_without_mfa_sets_it_up_at_sign_in(flow):
    """Password alone gives an admin no session; the first valid code activates MFA, signs in and
    returns the recovery codes once.
    Expected: setup step, no cookie; then session + 8 recovery codes"""
    out = login("admin@example.com")
    assert out["mfa"] == "setup" and out["secret"] and out["otpauth_uri"].startswith("otpauth://")
    assert not hasattr(out, "headers")                                   # a dict: no Set-Cookie
    expect_status(lambda: second_step(out["mfa_token"], "000000"), 401)
    resp = second_step(out["mfa_token"], flow.code(1))
    assert "session-1" in resp.headers["set-cookie"] and len(body(resp)["recovery_codes"]) == 8
    assert flow.sessions[-1] == (1, False, True, "admin")                     # session marked as MFA-verified
    expect_status(lambda: second_step(out["mfa_token"], flow.code(1)), 401)     # challenge used up


def test_enrolled_user_needs_a_code_and_a_code_works_once(flow):
    flow.rows[1] = {"secret": mfa.new_secret(), "enabled": True, "last": -1}
    out = login("admin@example.com")
    assert out == {"mfa": "verify", "mfa_token": out["mfa_token"]}
    code = flow.code(1)
    assert "session-1" in second_step(out["mfa_token"], code).headers["set-cookie"]
    again = login("admin@example.com")
    expect_status(lambda: second_step(again["mfa_token"], code), 401)          # replayed code


def test_recovery_code_signs_in_once(flow):
    flow.rows[1] = {"secret": mfa.new_secret(), "enabled": True, "last": -1}
    flow.recovery[1] = ["ABCD-EFGH"]
    assert second_step(login("admin@example.com")["mfa_token"], "ABCD-EFGH").status_code == 200
    expect_status(lambda: second_step(login("admin@example.com")["mfa_token"], "ABCD-EFGH"), 401)


def test_wrong_codes_count_towards_the_lockout(flow):
    """A challenge allows 5 attempts; wrong codes also count on the account (5 per 15 minutes).
    Expected: after 5 wrong codes the account is throttled (429)"""
    flow.rows[1] = {"secret": mfa.new_secret(), "enabled": True, "last": -1}
    token = login("admin@example.com")["mfa_token"]
    for _ in range(5):
        expect_status(lambda: second_step(token, "000000"), 401)
    expect_status(lambda: login("admin@example.com"), 429)


def test_users_without_mfa_and_optional_mode_sign_in_directly(flow, monkeypatch):
    assert "session-2" in login("user@example.com").headers["set-cookie"]
    assert flow.sessions[-1][2] is False                                       # password only
    monkeypatch.setenv("ADMIN_MFA", "optional")
    assert "session-1" in login("admin@example.com").headers["set-cookie"]


def test_expired_or_unknown_challenge_is_refused(flow, monkeypatch):
    expect_status(lambda: second_step("x" * 40, "123456"), 401)
    token = login("admin@example.com")["mfa_token"]
    for c in mfa._challenges.values():
        c["expires"] = 0
    expect_status(lambda: second_step(token, flow.code(1)), 401)


def test_secret_never_logged(flow, caplog):
    out = login("admin@example.com")
    second_step(out["mfa_token"], flow.code(1))
    assert out["secret"] not in caplog.text and out["mfa_token"] not in caplog.text


# ------------------------------------------------------------------ self-service and admin reset
def test_user_can_enable_and_disable_own_mfa(flow, db, monkeypatch):
    db.sessions["u2"] = {**USER}
    r = req(cookie="u2")
    monkeypatch.setattr(routes_account, "session_user_from", lambda request: USER)
    ended, marked = [], []
    monkeypatch.setattr(auth, "delete_other_sessions", lambda uid, keep: ended.append((uid, keep)))
    monkeypatch.setattr(auth, "mark_session_mfa", marked.append)
    setup = routes_account.mfa_setup(r)
    assert setup["secret"] and routes_account.mfa_status(r)["enabled"] is False
    expect_status(lambda: routes_account.mfa_enable(routes_account.MfaCodeRequest(code="000000"), r), 400)
    assert len(routes_account.mfa_enable(routes_account.MfaCodeRequest(code=flow.code(2)), r)["recovery_codes"]) == 8
    assert ended == [(2, "u2")] and marked == ["u2"]          # other sessions signed out, this one verified
    expect_status(lambda: routes_account.mfa_setup(r), 409)
    expect_status(lambda: routes_account.mfa_disable(routes_account.MfaCodeRequest(code="000000"), r), 400)
    assert routes_account.mfa_disable(routes_account.MfaCodeRequest(code=flow.code(2, offset=1)), r)["ok"]
    assert routes_account.mfa_status(r)["enabled"] is False


def test_admin_cannot_switch_off_required_mfa(flow, monkeypatch):
    monkeypatch.setattr(routes_account, "session_user_from", lambda request: ADMIN)
    flow.rows[1] = {"secret": mfa.new_secret(), "enabled": True, "last": -1}
    expect_status(lambda: routes_account.mfa_disable(routes_account.MfaCodeRequest(code=flow.code(1)), req()), 409)
    assert routes_account.mfa_status(req())["required"] is True


def test_admin_reset_of_another_users_mfa(flow, monkeypatch):
    """Lost phone: an admin removes another user's MFA and signs them out; never their own.
    Expected: MFA gone + sessions deleted; 409 for self"""
    signed_out = []
    monkeypatch.setattr(routes_account, "admin_actor", lambda request: ("admin@example.com", 1))
    monkeypatch.setattr(auth, "delete_user_sessions", signed_out.append)
    flow.rows[2] = {"secret": mfa.new_secret(), "enabled": True, "last": -1}
    assert routes_account.admin_mfa_reset(2, req())["ok"] and 2 not in flow.rows and signed_out == [2]
    expect_status(lambda: routes_account.admin_mfa_reset(1, req()), 409)
