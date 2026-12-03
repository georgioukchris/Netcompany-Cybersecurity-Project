"""Least privilege towards PostgreSQL: the API's database password is checked where it is really
used (DATABASE_URL), the owner password never reaches an API that does not migrate, and an API
without migration rights refuses to run on a missing schema."""
import pytest

from core import config_check
from core import database
from security.helpers import each

STRONG = "Xk3vR9pLm2QwT7zN8bYc4HdJ6sF1aE5u"
KEY = "Pq7wR2nX9vL4mK8tY3bZ6cH1dJ5sF0aG"


def test_database_credentials_rules():
    """Expected: a problem exactly for weak / placeholder passwords and for a leaked owner password"""
    def check(case):
        problems = config_check.validate_environment({**case["env"], "DATA_ENCRYPTION_KEY": KEY})
        assert bool(problems) == case["bad"], problems
    each([
        {"env": {"DATABASE_URL": "postgresql://nexguard_app:short@db/x"}, "bad": True, "desc": "weak app password in URL"},
        {"env": {"DATABASE_URL": f"postgresql://nexguard_app:{STRONG}@db/x"}, "bad": False, "desc": "strong app password"},
        {"env": {"DATABASE_URL": "postgresql://app:change_me@db/x"}, "bad": True, "desc": "placeholder in URL"},
        {"env": {"POSTGRES_PASSWORD": STRONG}, "bad": False, "desc": "no URL: POSTGRES_PASSWORD checked (dev)"},
        {"env": {"DATABASE_URL": f"postgresql://nexguard_app:{STRONG}@db/x", "DB_MIGRATE": "false",
                 "POSTGRES_PASSWORD": STRONG}, "bad": True, "desc": "owner password leaked to a non-migrating API"},
        {"env": {"DATABASE_URL": f"postgresql://nexguard_app:{STRONG}@db/x", "DB_MIGRATE": "false",
                 "POSTGRES_PASSWORD": ""}, "bad": False, "desc": "Docker layout (owner password blanked)"},
    ], check)


class _Conn:
    """Answers the two queries of check_schema: is there a migrations table, which version."""
    def __init__(self, version): self.version, self.sql = version, []
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def execute(self, sql, params=()):
        self.sql.append(sql)
        row = {"t": "schema_migrations" if self.version is not None else None, "v": self.version}
        return type("R", (), {"fetchone": lambda _s: row})()


def test_non_migrating_api_checks_the_version_and_never_runs_ddl(monkeypatch):
    """DB_MIGRATE=false: init_db only compares the recorded schema version with this release's;
    it never executes a migration.
    Expected: passes at the latest version; RuntimeError naming the migrate service when behind or
    never migrated; only SELECTs were sent"""
    monkeypatch.setenv("DB_MIGRATE", "false")
    latest = database.latest_version()
    conn = _Conn(latest)
    monkeypatch.setattr(database, "get_connection", lambda: conn)
    database.init_db()
    for behind in (latest - 1, None):
        monkeypatch.setattr(database, "get_connection", lambda b=behind: _Conn(b))
        with pytest.raises(RuntimeError, match="migrate"):
            database.init_db()
    assert all(q.lstrip().upper().startswith("SELECT") for q in conn.sql)


def test_migration_files_are_well_formed():
    """Numbered NNNN_lower_snake.sql, no gaps, no duplicates; the shell runner and the Python runner
    use the same checksum (SHA-256 of the file bytes).
    Expected: versions 1..N; checksum = sha256 of the file"""
    import hashlib
    found = database.migrations()
    assert [m.version for m in found] == list(range(1, len(found) + 1))
    for m in found:
        assert m.checksum == hashlib.sha256(m.path.read_bytes()).hexdigest()
    shell = (database.MIGRATION_DIR_CANDIDATES[1].parent / "migrate.sh").read_text(encoding="utf-8")
    assert "sha256sum" in shell and "schema_migrations" in shell and "-1 -f" in shell


def test_app_role_script_grants_rows_only():
    """database/app_role.sql: no superuser / createdb / createrole, rows only, idempotent form.
    Expected: the dangerous attributes are explicitly denied, no ALL PRIVILEGES"""
    from pathlib import Path
    sql = (Path(__file__).resolve().parents[3] / "database" / "app_role.sql").read_text(encoding="utf-8")
    for attr in ("NOSUPERUSER", "NOCREATEDB", "NOCREATEROLE", "NOREPLICATION", "NOBYPASSRLS"):
        assert attr in sql
    assert "GRANT ALL" not in sql.upper().replace("REVOKE ALL", "")
    assert "WHERE NOT EXISTS (SELECT FROM pg_roles" in sql
