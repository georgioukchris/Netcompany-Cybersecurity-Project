"""The API's database role (database/app_role.sql) against a real PostgreSQL: everything the API
does works, everything else is refused. CI creates the role with the same script as the
`migrate` service and sets AI_SHIELD_TEST_APP_DATABASE_URL."""
import os
import uuid

import pytest

URL = os.getenv("AI_SHIELD_TEST_APP_DATABASE_URL")
pytestmark = pytest.mark.skipif(not URL, reason="AI_SHIELD_TEST_APP_DATABASE_URL not set")

psycopg = pytest.importorskip("psycopg")
pytest.importorskip("psycopg_pool")

from identity import auth  # noqa: E402
from core import database  # noqa: E402
from core import retention  # noqa: E402
from security.helpers import each  # noqa: E402


@pytest.fixture(scope="module", autouse=True)
def as_app_role():
    old_url, old_migrate = database.DATABASE_URL, os.environ.get("DB_MIGRATE")
    database.close_pool()
    database.DATABASE_URL = URL
    os.environ["DB_MIGRATE"] = "false"
    yield
    database.close_pool()
    database.DATABASE_URL = old_url
    if old_migrate is None:
        os.environ.pop("DB_MIGRATE", None)
    else:
        os.environ["DB_MIGRATE"] = old_migrate


def test_the_api_works_as_the_app_role():
    """Schema check, accounts, incidents, sessions and the retention purge all run with rows-only rights.
    Expected: no permission error"""
    database.init_db()                                     # DB_MIGRATE=false -> schema check only
    user = auth.create_user(f"role-{uuid.uuid4().hex[:8]}@example.com", "Role", "user", None)
    token, _ = auth.create_session(user["id"], False)
    assert auth.session_user(token)["id"] == user["id"]
    incident = database.save_incident("team:IT", "chatgpt", "BLOCK", "HIGH", [{"type": "API_SECRET", "count": 1}])
    rows, total = database.search_incidents({"person": "team:IT"}, 5, 0, False)
    assert total >= 1 and any(r["id"] == incident["id"] for r in rows)
    retention.purge(3650)
    auth.delete_user(user["id"])


def test_everything_else_is_refused():
    """Expected: InsufficientPrivilege (or another permission error) for each statement"""
    def check(case):
        with pytest.raises(psycopg.Error), database.get_connection() as conn:
            conn.execute(case["sql"])
    each([
        {"sql": "CREATE TABLE evil (i int)", "desc": "create table"},
        {"sql": "ALTER TABLE incidents ADD COLUMN evil int", "desc": "alter table"},
        {"sql": "DROP TABLE incidents", "desc": "drop table"},
        {"sql": "TRUNCATE incidents", "desc": "truncate"},
        {"sql": "COPY incidents TO PROGRAM 'id'", "desc": "run a program on the database server"},
        {"sql": "SELECT pg_read_file('/etc/passwd')", "desc": "read a server file"},
        {"sql": "CREATE ROLE evil", "desc": "create a role"},
    ], check)
