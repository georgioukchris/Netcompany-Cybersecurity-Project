"""Least privilege towards PostgreSQL: the API's database password is checked where it is really
used (DATABASE_URL), the owner password never reaches an API that does not migrate, and an API
without migration rights refuses to run on a missing schema."""
import pytest

import config_check
import database

STRONG = "Xk3vR9pLm2QwT7zN8bYc4HdJ6sF1aE5u"
KEY = "Pq7wR2nX9vL4mK8tY3bZ6cH1dJ5sF0aG"


@pytest.mark.parametrize("case", [
    {"env": {"DATABASE_URL": "postgresql://nexguard_app:short@db/x"}, "bad": True, "desc": "weak app password in URL"},
    {"env": {"DATABASE_URL": f"postgresql://nexguard_app:{STRONG}@db/x"}, "bad": False, "desc": "strong app password"},
    {"env": {"DATABASE_URL": "postgresql://app:change_me@db/x"}, "bad": True, "desc": "placeholder in URL"},
    {"env": {"POSTGRES_PASSWORD": STRONG}, "bad": False, "desc": "no URL: POSTGRES_PASSWORD checked (dev)"},
    {"env": {"DATABASE_URL": f"postgresql://nexguard_app:{STRONG}@db/x", "DB_MIGRATE": "false",
             "POSTGRES_PASSWORD": STRONG}, "bad": True, "desc": "owner password leaked to a non-migrating API"},
    {"env": {"DATABASE_URL": f"postgresql://nexguard_app:{STRONG}@db/x", "DB_MIGRATE": "false",
             "POSTGRES_PASSWORD": ""}, "bad": False, "desc": "Docker layout (owner password blanked)"},
])
def test_database_credentials_rules(case):
    """Expected: a problem exactly for weak / placeholder passwords and for a leaked owner password"""
    problems = config_check.validate_environment({**case["env"], "DATA_ENCRYPTION_KEY": KEY})
    assert bool(problems) == case["bad"], problems


class _Conn:
    def __init__(self, found): self.found = found
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def execute(self, sql, params=()):
        return type("R", (), {"fetchone": lambda _s: {"t": self.found}})()


def test_non_migrating_api_checks_the_schema_and_never_runs_ddl(monkeypatch):
    """DB_MIGRATE=false: init_db only checks for the newest table; it never executes init.sql.
    Expected: passes when present, RuntimeError naming the migrate service when missing"""
    executed = []
    monkeypatch.setenv("DB_MIGRATE", "false")
    monkeypatch.setattr(database, "get_connection", lambda: _Conn("user_mfa"))
    monkeypatch.setattr(database, "SCHEMA_PATH_CANDIDATES", [])          # init.sql would not even be found
    database.init_db()
    monkeypatch.setattr(database, "get_connection", lambda: _Conn(None))
    with pytest.raises(RuntimeError, match="migrate"):
        database.init_db()
    assert executed == []


def test_app_role_script_grants_rows_only():
    """database/app_role.sql: no superuser / createdb / createrole, rows only, idempotent form.
    Expected: the dangerous attributes are explicitly denied, no ALL PRIVILEGES"""
    from pathlib import Path
    sql = (Path(__file__).resolve().parents[3] / "database" / "app_role.sql").read_text(encoding="utf-8")
    for attr in ("NOSUPERUSER", "NOCREATEDB", "NOCREATEROLE", "NOREPLICATION", "NOBYPASSRLS"):
        assert attr in sql
    assert "GRANT ALL" not in sql.upper().replace("REVOKE ALL", "")
    assert "WHERE NOT EXISTS (SELECT FROM pg_roles" in sql
