"""Runtime hardening that needs no database: the file worker refuses to parse without its
resource limits, "last seen" writes are throttled, and the database layer uses a pool."""
import io
import json
import sys
import types

import pytest

from identity import auth
from core import database
from dlp import file_scan
from identity import installs


# ------------------------------------------------------------------ file worker limits
def run_child(monkeypatch, problem, allow=False):
    monkeypatch.setattr(file_scan, "apply_worker_limits", lambda: problem)
    monkeypatch.setenv("FILE_SCAN_ALLOW_UNLIMITED", "true" if allow else "")
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(b"txt\nhello world")))
    monkeypatch.setattr(sys, "stdout", out)
    file_scan._child_main()
    return json.loads(out.getvalue())


def test_worker_refuses_to_parse_without_limits(monkeypatch):
    """A worker without memory/CPU limits must not parse the file (NO SCAN - NO SEND).
    Expected: ok=False, code=no_isolation => the API blocks the file."""
    out = run_child(monkeypatch, "the resource module is not available on this OS")
    assert out["ok"] is False and out["code"] == "no_isolation"


def test_worker_parses_when_limits_are_in_force(monkeypatch):
    out = run_child(monkeypatch, None)
    assert out["ok"] is True and "hello world" in out["text"]


def test_unlimited_worker_only_with_explicit_development_switch(monkeypatch):
    out = run_child(monkeypatch, "setrlimit failed", allow=True)
    assert out["ok"] is True


def test_limits_apply_on_this_platform():
    """The CI / Docker platform (Linux) supports the limits, so files are inspected there."""
    if sys.platform.startswith("linux"):
        import subprocess
        code = ("import sys; from dlp import file_scan; sys.exit(0 if file_scan.apply_worker_limits() is None else 1)")
        backend = file_scan.__file__.rsplit("/", 2)[0]
        assert subprocess.run([sys.executable, "-c", code], cwd=backend, check=False).returncode == 0


def test_no_isolation_reaches_the_api_as_a_block(monkeypatch):
    class Proc:
        stdout = json.dumps({"ok": False, "code": "no_isolation", "message": "x", "detail": "d"}).encode()
    monkeypatch.setattr("subprocess.run", lambda *a, **k: Proc())
    with pytest.raises(file_scan.FileInspectionError) as err:
        file_scan.extract_isolated("txt", b"hello")
    assert err.value.code == "no_isolation"


# ------------------------------------------------------------------ throttled "last seen" writes
class FakeConn:
    def __init__(self, rows):
        self.rows, self.sql = list(rows), []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=()):
        self.sql.append((" ".join(sql.split()), params))
        row = self.rows.pop(0) if self.rows else None
        return types.SimpleNamespace(fetchone=lambda: row)


def test_session_lookup_does_not_write_when_recently_seen(monkeypatch):
    conn = FakeConn([{"id": 1, "email": "a@example.com", "display_name": "A", "role": "user", "mfa": False,
                      "stale": False, "idle": False}])
    monkeypatch.setattr(auth, "get_connection", lambda: conn)
    user = auth.session_user("t" * 43)
    assert user == {"id": 1, "email": "a@example.com", "display_name": "A", "role": "user", "mfa": False}
    assert len(conn.sql) == 1 and conn.sql[0][0].startswith("SELECT")


def test_session_lookup_refreshes_last_seen_when_stale(monkeypatch):
    conn = FakeConn([{"id": 1, "email": "a@example.com", "display_name": "A", "role": "user", "mfa": False,
                      "stale": True, "idle": False}])
    monkeypatch.setattr(auth, "get_connection", lambda: conn)
    auth.session_user("t" * 43)
    assert [q.split()[0] for q, _ in conn.sql] == ["SELECT", "UPDATE"]


def test_unknown_or_expired_session_is_none(monkeypatch):
    conn = FakeConn([None])
    monkeypatch.setattr(auth, "get_connection", lambda: conn)
    assert auth.session_user("t" * 43) is None and len(conn.sql) == 1


def test_install_heartbeat_is_conditional(monkeypatch):
    """The heartbeat UPDATE only matches when last_seen is old or guard state / version changed,
    so most extension requests write nothing."""
    conn = FakeConn([])
    monkeypatch.setattr(installs, "get_connection", lambda: conn)
    installs.touch_install(7, guard_state="on", version="2.2.0")
    sql, params = conn.sql[0]
    assert "last_seen_at < NOW() - make_interval(secs => %s)" in sql and "IS DISTINCT FROM" in sql
    assert params == ("on", "2.2.0", 7, database.LAST_SEEN_RESOLUTION_S, "on", "2.2.0")


# ------------------------------------------------------------------ connection pool
def test_get_connection_uses_the_pool(monkeypatch):
    calls = []

    class Pool:
        check_connection = staticmethod(lambda conn: None)

        def __class_getitem__(cls, _conn):       # generic like psycopg_pool.ConnectionPool
            return cls

        def __init__(self, conninfo, **kw):
            calls.append(kw)

        def connection(self):
            return "pooled"

    monkeypatch.setattr(database, "ConnectionPool", Pool)
    monkeypatch.setattr(database, "DATABASE_URL", "postgresql://example")
    monkeypatch.setattr(database, "_pool", None)
    monkeypatch.delenv("DB_POOL_DISABLED", raising=False)
    assert database.get_connection() == "pooled" and database.get_connection() == "pooled"
    assert len(calls) == 1                                   # one pool, created lazily, reused
    assert calls[0]["max_size"] == database.DB_POOL_MAX_SIZE and calls[0]["open"] is True
    assert calls[0]["check"] is Pool.check_connection        # broken idle connections are replaced


def test_pool_timeout_is_handled_as_database_unavailable():
    """PoolTimeout must be a psycopg.OperationalError so the API answers 503 and retries the schema."""
    pool = pytest.importorskip("psycopg_pool")
    import psycopg
    assert issubclass(pool.PoolTimeout, psycopg.OperationalError)
