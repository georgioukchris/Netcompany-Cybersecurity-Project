"""Admin Console → Users (api/routes_users.py): creation and invitation, role / disable / rename,
the "at least one active admin" and "not yourself" rules, deletion and the account history."""
import pydantic
import pytest

from security import fastapi_shim

fastapi_shim.install()
import os  # noqa: E402
os.environ.setdefault("DATABASE_URL", "postgresql://unused")
from identity import auth  # noqa: E402
from api import routes_users  # noqa: E402
from security.test_api_endpoints import expect_status, req  # noqa: E402
from security.helpers import each  # noqa: E402


@pytest.fixture
def users(monkeypatch):
    """In-memory accounts; records history, invitations, sign-outs and mails."""
    st = {"users": {1: {"id": 1, "email": "boss@company.gr", "display_name": "Boss", "role": "admin", "disabled": False,
                        "has_password": True, "name": "Boss", "created_at": None, "last_login_at": None,
                        "invite_expires_at": None, "active_sessions": 1, "mfa": True}},
          "log": [], "signed_out": [], "mails": [], "next": 2}

    def create(email, name, role, password):
        uid = st["next"]; st["next"] += 1
        st["users"][uid] = {"id": uid, "email": email, "display_name": name, "name": name, "role": role,
                            "disabled": False, "has_password": False, "created_at": None, "last_login_at": None,
                            "invite_expires_at": None, "active_sessions": 0, "mfa": False}
        return st["users"][uid]

    def update(uid, role, disabled, name):
        u = st["users"][uid]
        if role is not None: u["role"] = role
        if disabled is not None: u["disabled"] = disabled
        if name is not None: u["display_name"] = name
    m = monkeypatch.setattr
    m(auth, "get_user_by_email", lambda e: next((u for u in st["users"].values() if u["email"] == e), None))
    m(auth, "get_user", lambda uid: dict(st["users"][uid]) if uid in st["users"] else None)
    m(auth, "create_user", create)
    m(auth, "update_user", update)
    m(auth, "active_admins_except", lambda uid: sum(1 for u in st["users"].values()
                                                    if u["role"] == "admin" and not u["disabled"] and u["id"] != uid))
    m(auth, "delete_user_sessions", st["signed_out"].append)
    m(auth, "log_activity", lambda *a: st["log"].append(a))
    m(auth, "create_reset", lambda uid, purpose: f"tok-{uid}-{purpose}")
    m(auth, "send_mail", lambda to, subj, body: bool(st.get("smtp")) and (st["mails"].append((to, body)) or True))
    m(auth, "mail_configured", lambda: bool(st.get("smtp")))
    m(auth, "list_users", lambda: list(st["users"].values()))
    m(auth, "recent_activity", lambda n: [])
    m(routes_users, "admin_actor", lambda request: ("boss@company.gr", 1))
    return st


def create(body):
    return routes_users.admin_create_user(routes_users.UserCreateRequest(**body), req(path="/api/admin/users"))


def patch(uid, **body):
    return routes_users.admin_update_user(uid, routes_users.UserUpdateRequest(**body), req(method="PATCH"))


def test_create_invites_with_a_link_only_when_there_is_no_email(users):
    """Without SMTP the admin gets the one-time link to pass on; with SMTP it only goes by e-mail.
    Expected: link returned / not returned; CREATE + INVITE in the history"""
    out = create({"email": " Maria@Company.gr ", "name": "Μαρία", "role": "user"})
    assert out["user"]["email"] == "maria@company.gr" and out["invite_link"].endswith("/login/#invite=tok-2-invite")
    users["smtp"] = True
    out = create({"email": "nikos@company.gr", "role": "admin"})
    assert out["invite_link"] is None and out["invite_sent"] is True and users["mails"][-1][0] == "nikos@company.gr"
    assert [a[1] for a in users["log"]] == ["CREATE", "INVITE", "CREATE", "INVITE"]


def test_create_rejects_bad_input():
    def check(case):
        with pytest.raises(pydantic.ValidationError):
            routes_users.UserCreateRequest(**case["body"])
    each([{"body": {"email": "not-an-email"}, "desc": "bad e-mail"},
                                      {"body": {"email": "a@b.gr", "role": "root"}, "desc": "unknown role"},
                                      {"body": {"email": "a@b.gr", "name": "<script>"}, "desc": "markup in the name"}], check)


def test_duplicate_email_is_refused(users):
    expect_status(lambda: create({"email": "boss@company.gr"}), 409)


def test_last_admin_and_self_cannot_lose_admin(users):
    """Expected: 409 for demoting / disabling yourself or the last active admin"""
    expect_status(lambda: patch(1, role="user"), 409)
    expect_status(lambda: patch(1, disabled=True), 409)
    create({"email": "second@company.gr", "role": "admin"})
    expect_status(lambda: patch(1, disabled=True), 409)            # still yourself
    users["users"][1]["disabled"] = True                           # boss disabled elsewhere: 2 is the last admin
    expect_status(lambda: patch(2, role="user"), 409)
    expect_status(lambda: routes_users.admin_delete_user(2, req(method="DELETE")), 409)


def test_role_change_and_disable_sign_the_user_out(users):
    """A privilege change or disabling ends every session of that user at once.
    Expected: ROLE / DISABLE / RENAME in the history; sessions deleted for role and disable"""
    create({"email": "u@company.gr"})
    patch(2, role="admin")
    patch(2, disabled=True)
    patch(2, name="Νέο όνομα")
    assert users["signed_out"] == [2, 2]
    assert [a[1] for a in users["log"][-3:]] == ["ROLE", "DISABLE", "RENAME"]
    patch(2, disabled=False)
    assert users["log"][-1][1] == "ENABLE" and users["signed_out"] == [2, 2]
    expect_status(lambda: patch(99, name="x"), 404)


def test_reinvite_and_list(users):
    create({"email": "u@company.gr"})
    out = routes_users.admin_reinvite_user(2, req())
    assert out["invite_link"].endswith("#invite=tok-2-invite")
    users["users"][2]["disabled"] = True
    expect_status(lambda: routes_users.admin_reinvite_user(2, req()), 409)
    listed = {u["email"]: u for u in routes_users.admin_users(req(method="GET"))["users"]}
    assert listed["u@company.gr"]["status"] == "disabled" and listed["boss@company.gr"]["mfa"] is True


def test_delete_rules(users):
    expect_status(lambda: routes_users.admin_delete_user(1, req(method="DELETE")), 409)       # yourself
    expect_status(lambda: routes_users.admin_delete_user(99, req(method="DELETE")), 404)
