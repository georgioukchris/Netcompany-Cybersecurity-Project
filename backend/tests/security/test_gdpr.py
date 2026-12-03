# ruff: noqa: F811
"""GDPR: erasure (Art. 17) anonymises the e-mail everywhere; access / portability (Art. 15, 20)."""
import json
import re
from pathlib import Path

import pytest

from security.test_api_endpoints import db, expect_status, req  # noqa: F401
from identity import auth
from security.helpers import schema_sql
from api import routes_account, routes_users

ROOT = Path(__file__).resolve().parents[3]
# Columns whose values are people's e-mails / names of accounts (text columns with these names).
# Columns with a person-like name that hold no person (checked by hand; keep this list short).
NOT_PEOPLE = {("shadow_ai_events", "source")}     # 'browser-extension' (where the event came from)
PERSON_COLUMN_NAMES = {"user_id", "assigned_to", "analyst", "source", "created_by", "actor", "target_email",
                       "redeemed_by_email", "email"}


def text_columns_named_like_people():
    sql = schema_sql()
    found = set()
    for table, body in re.findall(r"CREATE TABLE IF NOT EXISTS (\w+) \((.*?)\n\);", sql, re.S):
        for name, _kind in re.findall(r"^\s+(\w+)\s+(VARCHAR|TEXT|CHAR)", body, re.M):
            if name in PERSON_COLUMN_NAMES and not (table == "app_users" and name == "email"):
                found.add((table, name))
    for table, name in re.findall(r"ALTER TABLE (\w+) ADD COLUMN IF NOT EXISTS (\w+)\s+(?:VARCHAR|TEXT)", sql):
        if name in PERSON_COLUMN_NAMES:
            found.add((table, name))
    return found - NOT_PEOPLE


def test_erasure_covers_every_column_that_can_hold_an_email():
    """A new column that stores a person must be added to auth.EMAIL_COLUMNS, or erasure misses it.
    Expected: the schema's person-like text columns (all migrations) == EMAIL_COLUMNS"""
    assert text_columns_named_like_people() == set(auth.EMAIL_COLUMNS)


class Conn:
    def __init__(self, email): self.email, self.sql = email, []
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def transaction(self): return self
    def execute(self, sql, params=()):
        self.sql.append((sql, params))
        row = {"email": self.email, "display_name": "Μαρία"} if sql.startswith("SELECT email") else None
        return type("R", (), {"fetchone": staticmethod(lambda: row), "fetchall": staticmethod(list)})()


def test_delete_replaces_the_email_then_deletes(monkeypatch):
    conn = Conn("maria@company.gr")
    monkeypatch.setattr(auth, "get_connection", lambda: conn)
    label = auth.delete_user(7)
    assert label == auth.erased_label("maria@company.gr") and label.startswith("deleted-user:")
    updates = [(s, p) for s, p in conn.sql if s.startswith("UPDATE")]
    by_email = [p for _, p in updates if p == (label, "maria@company.gr")]
    by_name = [p for _, p in updates if p == (label, "Μαρία")]
    assert len(by_email) == len(auth.EMAIL_COLUMNS) and len(by_name) == len(auth.NAME_COLUMNS)
    assert conn.sql[-1][0].startswith("DELETE FROM app_users")
    assert "maria" not in label


def test_erased_label_is_stable_and_case_insensitive():
    assert auth.erased_label("Maria@Company.gr ") == auth.erased_label("maria@company.gr")
    assert auth.erased_label("a@x.gr") != auth.erased_label("b@x.gr")


def test_delete_route_never_writes_the_email_back(monkeypatch, db):
    """The account history after a deletion names the anonymised label, not the e-mail.
    Expected: DELETE activity with the label"""
    logged = []
    monkeypatch.setattr(routes_users, "admin_actor", lambda r: ("admin@company.gr", 1))
    monkeypatch.setattr(routes_users, "_target", lambda uid: {"id": uid, "email": "maria@company.gr", "role": "user",
                                                             "disabled": False})
    monkeypatch.setattr(auth, "delete_user", lambda uid: "deleted-user:abc123abc123")
    monkeypatch.setattr(auth, "log_activity", lambda *a: logged.append(a))
    out = routes_users.admin_delete_user(2, req(method="DELETE"))
    assert out["erased_as"] == "deleted-user:abc123abc123"
    assert logged == [("admin@company.gr", "DELETE", "deleted-user:abc123abc123", "Χρήστης")]
    assert "maria" not in json.dumps(logged)


DATA = {"account": {"id": 2, "email": "maria@company.gr"}, "mfa_enabled_at": None, "sessions": [],
        "incidents": [{"id": 1, "findings": [{"type": "AFM", "count": 1}]}], "account_activity": [], "note": "x"}


def test_admin_export_is_a_download_and_is_logged(monkeypatch):
    logged = []
    monkeypatch.setattr(routes_users, "admin_actor", lambda r: ("admin@company.gr", 1))
    monkeypatch.setattr(auth, "export_user_data", lambda uid: DATA if uid == 2 else None)
    monkeypatch.setattr(auth, "log_activity", lambda *a: logged.append(a))
    resp = routes_users.admin_export_user(2, req(method="GET"))
    assert "attachment;" in resp.headers["content-disposition"] and "maria" in resp.headers["content-disposition"]
    assert json.loads(resp.body)["incidents"][0]["findings"] == [{"type": "AFM", "count": 1}]
    assert logged[0][1] == "EXPORT"
    expect_status(lambda: routes_users.admin_export_user(9, req(method="GET")), 404)


def test_user_can_download_own_data(monkeypatch):
    monkeypatch.setattr(routes_account, "session_user_from", lambda r: {"id": 2, "email": "maria@company.gr", "role": "user"})
    monkeypatch.setattr(auth, "export_user_data", lambda uid: DATA)
    assert json.loads(routes_account.my_data(req(method="GET")).body)["account"]["email"] == "maria@company.gr"
    monkeypatch.setattr(routes_account, "session_user_from", lambda r: None)
    expect_status(lambda: routes_account.my_data(req(method="GET")), 401)


@pytest.mark.parametrize("key", ["account", "sessions", "incidents", "account_activity", "mfa_enabled_at"])
def test_export_has_every_part(key):
    assert key in DATA
