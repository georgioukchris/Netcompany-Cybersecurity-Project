import hashlib
import os
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, LiteralString, TypeAlias, cast
from pathlib import Path
from datetime import datetime, timedelta, UTC
import random
import re
import threading
import time

import psycopg
from psycopg.rows import DictRow, dict_row
from psycopg.types.json import Jsonb

from core import runtime_secrets

if TYPE_CHECKING:
    from psycopg_pool import ConnectionPool as Pool

try:
    from psycopg_pool import ConnectionPool
except ImportError:          # offline unit-test sandbox only; the Docker image always has it
    ConnectionPool = None

# No built-in default credentials: DATABASE_URL must be provided, or built by runtime_secrets from
# DB_HOST + APP_DB_PASSWORD(_FILE) (docker-compose); the API validates the password at start-up.
runtime_secrets.apply()          # idempotent (also applied on import)
DATABASE_URL = os.getenv("DATABASE_URL", "")

# Connection pool: connections are opened once and reused instead of one new PostgreSQL connection
# per query. Size it to the expected concurrency (uvicorn runs sync endpoints in a thread pool).
DB_POOL_MIN_SIZE = int(os.getenv("DB_POOL_MIN_SIZE", "1"))
DB_POOL_MAX_SIZE = int(os.getenv("DB_POOL_MAX_SIZE", "10"))
DB_POOL_TIMEOUT_S = float(os.getenv("DB_POOL_TIMEOUT_S", "5"))
# "last seen" timestamps (sessions, extension installs) are written at most once per this many
# seconds per row, not on every request: a dashboard / extension makes many calls per minute.
LAST_SEEN_RESOLUTION_S = int(os.getenv("LAST_SEEN_RESOLUTION_S", "60"))
# Every connection returns rows as dicts (row["column"]); the type says so too.
DbConnection: TypeAlias = psycopg.Connection[DictRow]  # noqa: UP040 - also used at run time (connect, pool class)
_CONNECT_TIMEOUT_S = 5
_pool: "Pool[DbConnection] | None" = None
_pool_lock = threading.Lock()


def _get_pool() -> "Pool[DbConnection]":
    global _pool  # noqa: PLW0603 - one pool per process, created lazily
    if _pool is None:
        if ConnectionPool is None:
            raise RuntimeError("psycopg_pool is not installed (it is in requirements.txt)")
        with _pool_lock:
            if _pool is None:
                _pool = ConnectionPool(
                    DATABASE_URL, connection_class=DbConnection, min_size=DB_POOL_MIN_SIZE, max_size=DB_POOL_MAX_SIZE,
                    timeout=DB_POOL_TIMEOUT_S, kwargs={"row_factory": dict_row, "connect_timeout": _CONNECT_TIMEOUT_S},
                    name="nexguard",
                    # A connection broken while idle (database restart) is replaced, not handed out.
                    check=ConnectionPool[DbConnection].check_connection, open=True)
    return _pool


def get_connection() -> AbstractContextManager[DbConnection]:
    """`with get_connection() as conn:` gives a connection that commits on success and rolls back
    on error, then goes back to the pool (same contract as psycopg.connect as a context manager).
    If no connection is available within DB_POOL_TIMEOUT_S, psycopg_pool.PoolTimeout is raised:
    it is a psycopg.OperationalError, so callers handle it like "database unavailable"."""
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL is not set")
    if ConnectionPool is None or os.getenv("DB_POOL_DISABLED", "").lower() == "true":
        return DbConnection.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=_CONNECT_TIMEOUT_S)
    return _get_pool().connection()


def one(cursor: psycopg.Cursor[DictRow]) -> DictRow:
    """fetchone() for a query that always returns a row (an aggregate, INSERT ... RETURNING)."""
    row = cursor.fetchone()
    if row is None:
        raise RuntimeError("the query returned no row")
    return row


def pool_stats() -> dict:
    """Pool counters for diagnostics/tests (empty when no pool is in use)."""
    return _pool.get_stats() if _pool is not None else {}


def close_pool() -> None:
    """Close every pooled connection (application shutdown)."""
    global _pool  # noqa: PLW0603 - one pool per process, created lazily
    with _pool_lock:
        if _pool is not None:
            _pool.close()
            _pool = None


# Versioned migrations: database/migrations/NNNN_name.sql, applied in order, each once, recorded in
# schema_migrations with the file's SHA-256 (an applied file that changed stops the run).
# Docker: the `migrate` service (database owner) runs database/migrate.sh and the API runs as a role that
# can only read and write rows (database/app_role.sql), so DB_MIGRATE=false there and the API only checks
# the version. Without Docker (one database account) the API applies the migrations itself at start-up.
BACKEND_DIR = Path(__file__).resolve().parents[1]   # backend/ (this file is backend/core/)
MIGRATION_DIR_CANDIDATES = [
    BACKEND_DIR / "migrations",                       # Docker image (/app/migrations)
    BACKEND_DIR.parent / "database" / "migrations",   # source tree
]
_MIGRATION_RE = re.compile(r"^(\d{4})_([a-z0-9_]+)\.sql$")
MIGRATION_LOCK = 72_616_401         # pg_advisory_xact_lock key: one migrator at a time


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    path: Path

    @property
    def checksum(self) -> str:      # same as `sha256sum file` in migrate.sh
        return hashlib.sha256(self.path.read_bytes()).hexdigest()


def migrations() -> list[Migration]:
    for folder in MIGRATION_DIR_CANDIDATES:
        if folder.is_dir():
            found = []
            for path in sorted(folder.glob("*.sql")):
                m = _MIGRATION_RE.match(path.name)
                if not m:
                    raise RuntimeError(f"bad migration file name {path.name} (use NNNN_lower_snake.sql)")
                found.append(Migration(int(m.group(1)), m.group(2), path))
            versions = [m.version for m in found]
            if len(set(versions)) != len(versions):
                raise RuntimeError("two migrations share a version number")
            return found
    raise FileNotFoundError("database/migrations not found")


def latest_version() -> int:
    return max(m.version for m in migrations())


_CREATE_MIGRATIONS = """CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INT          PRIMARY KEY,
    name       VARCHAR(80)  NOT NULL,
    checksum   CHAR(64)     NOT NULL,
    applied_at TIMESTAMPTZ  NOT NULL DEFAULT NOW())"""


def migrate() -> list[int]:
    """Apply the pending migrations (database owner only). Returns the versions applied now."""
    applied_now = []
    with get_connection() as conn:
        conn.execute(_CREATE_MIGRATIONS)
        conn.commit()
        for m in migrations():
            with conn.transaction():
                conn.execute("SELECT pg_advisory_xact_lock(%s)", (MIGRATION_LOCK,))
                row = conn.execute("SELECT checksum FROM schema_migrations WHERE version = %s", (m.version,)).fetchone()
                if row is not None:
                    if row["checksum"] != m.checksum:
                        raise RuntimeError(f"migration {m.path.name} was changed after it was applied "
                                           "(checksum differs): add a new migration instead")
                    continue
                conn.execute(cast(LiteralString, m.path.read_text(encoding="utf-8")))   # file shipped in the image
                conn.execute("INSERT INTO schema_migrations (version, name, checksum) VALUES (%s, %s, %s)",
                             (m.version, m.name, m.checksum))
                applied_now.append(m.version)
    return applied_now


def migrations_enabled() -> bool:
    return os.getenv("DB_MIGRATE", "true").strip().lower() != "false"


def check_schema(attempts: int = 1, delay: float = 2.0) -> None:
    """DB_MIGRATE=false: only verify that the database is at this release's schema version."""
    expected = latest_version()
    for attempt in range(1, attempts + 1):
        try:
            with get_connection() as conn:
                table = one(conn.execute("SELECT to_regclass('public.schema_migrations') AS t"))["t"]
                current = one(conn.execute("SELECT MAX(version) AS v FROM schema_migrations"))["v"] if table else None
            if current != expected:
                raise RuntimeError(f"database schema is at version {current}, this release needs {expected}: run the "
                                   "migrate service (docker compose up migrate) or start once with DB_MIGRATE=true")
            return
        except psycopg.OperationalError:
            if attempt == attempts:
                raise
            time.sleep(delay)


def init_db(attempts: int = 1, delay: float = 2.0) -> None:
    """Bring the schema to this release (or only check it, DB_MIGRATE=false). Retries while the
    database is starting."""
    if not migrations_enabled():
        check_schema(attempts, delay)
        return
    for attempt in range(1, attempts + 1):
        try:
            migrate()
            return
        except psycopg.OperationalError:
            if attempt == attempts:
                raise
            time.sleep(delay)


# The incident fields every query returns (one list; the receipt is read only for the case view).
INCIDENT_COLUMNS: Final = """id, user_id, tool_name, action, risk, findings, created_at,
    status, assigned_to, resolution_category, resolution_note, status_updated_at, user_confirmed_at, content_type, install_id,
    policy_version"""


CONTENT_TYPES = {"text", "pdf", "image", "office", "data", "file"}


def save_incident(user_id: str, tool_name: str, action: str, risk: str, findings: list[dict],
                  content_type: str = "text", install_id: int | None = None, decision: list[dict] | None = None,
                  policy_version: str | None = None) -> dict:
    """decision: the receipt of the decision pipeline (stage names, types, rules; never values)."""
    # ALLOW (clean, or only low-risk basic data such as names) is logged for statistics
    # but needs no investigation.
    status = "AUTO_CLOSED" if action == "ALLOW" else "OPEN"
    query = f"""
        INSERT INTO incidents (user_id, tool_name, action, risk, findings, status, content_type, install_id, decision,
                               policy_version)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING {INCIDENT_COLUMNS};"""  # noqa: S608  # nosec B608 - constant column list
    with get_connection() as conn:
        return one(conn.execute(query, (user_id, tool_name, action, risk, Jsonb(findings), status,
                                        content_type if content_type in CONTENT_TYPES else "file", install_id,
                                        Jsonb(decision) if decision is not None else None, (policy_version or None))))


def confirm_warning_incident(incident_id: int, user_id: str, tool_name: str) -> dict | None:
    """Mark a recent WARN incident as confirmed by the user (same source/provider, last 15 min)."""
    with get_connection() as conn:
        return conn.execute(
            f"""UPDATE incidents SET user_confirmed_at = NOW()
                WHERE id = %s AND user_id = %s AND tool_name = %s AND action = 'WARN'
                  AND user_confirmed_at IS NULL AND created_at > NOW() - INTERVAL '15 minutes'
                RETURNING {INCIDENT_COLUMNS}""",  # noqa: S608  # nosec B608 - constant column list
            (incident_id, user_id, tool_name),
        ).fetchone()


# Server-side incident search for the Admin Console and the CSV export. ONE fixed statement:
# every filter is an optional named parameter (NULL = not used), so nothing is built from strings.
# A new filter = one line in the WHERE of _SEARCH_SQL + one key in INCIDENT_FILTER_KEYS
# (api/routes_admin.py validates the values).
INCIDENT_FILTER_KEYS = ("statuses", "risk", "provider", "types_path", "q", "q_id", "person", "since", "until")
_SEARCH_SQL = """
    SELECT id, user_id, tool_name, action, risk, findings, created_at, status, assigned_to,
           resolution_category, resolution_note, status_updated_at, user_confirmed_at, content_type, install_id,
           COUNT(*) OVER () AS total_count
    FROM incidents
    WHERE status <> 'AUTO_CLOSED'
      AND (%(statuses)s::text[] IS NULL OR status = ANY(%(statuses)s::text[]))
      AND (%(risk)s::text IS NULL OR risk = %(risk)s::text)
      AND (%(provider)s::text IS NULL OR tool_name = %(provider)s::text)
      AND (%(types_path)s::jsonpath IS NULL OR findings @? %(types_path)s::jsonpath)
      AND (%(q)s::text IS NULL OR id = %(q_id)s::bigint OR tool_name ILIKE %(q)s::text
           OR COALESCE(assigned_to, '') ILIKE %(q)s::text)
      AND (%(person)s::text IS NULL OR user_id = %(person)s::text)
      AND (%(since)s::timestamptz IS NULL OR created_at >= %(since)s::timestamptz)
      AND (%(until)s::timestamptz IS NULL OR created_at < %(until)s::timestamptz)
    -- triage: highest risk first, then the one waiting longest; otherwise newest first
    ORDER BY CASE WHEN %(triage)s THEN CASE risk WHEN 'CRITICAL' THEN 3 WHEN 'HIGH' THEN 2
                                                 WHEN 'MEDIUM' THEN 1 ELSE 0 END END DESC,
             CASE WHEN %(triage)s THEN created_at END ASC,
             created_at DESC, id DESC
    LIMIT %(limit)s OFFSET %(offset)s"""
_STATS_SQL = """
    SELECT COUNT(*) FILTER (WHERE status = 'OPEN') AS open,
           COUNT(*) FILTER (WHERE status = 'ACKNOWLEDGED') AS acknowledged,
           COUNT(*) FILTER (WHERE status = 'INVESTIGATING') AS investigating,
           COUNT(*) FILTER (WHERE status = 'RESOLVED') AS resolved,
           COUNT(*) FILTER (WHERE status IN ('OPEN', 'ACKNOWLEDGED', 'INVESTIGATING') AND risk = 'CRITICAL') AS active_critical,
           EXTRACT(EPOCH FROM AVG(status_updated_at - created_at) FILTER (WHERE status = 'RESOLVED'))::float AS mttr_seconds,
           COALESCE(MAX(id), 0) AS latest_id,
           COALESCE(ARRAY_AGG(DISTINCT tool_name), '{}') AS providers
    FROM incidents WHERE status <> 'AUTO_CLOSED'"""


def incident_params(filters: dict, limit: int = 50, offset: int = 0, triage: bool = False) -> dict:
    params = {k: filters.get(k) for k in INCIDENT_FILTER_KEYS}
    return {**params, "limit": limit, "offset": offset, "triage": triage}


def search_incidents(filters: dict, limit: int = 50, offset: int = 0, triage: bool = False) -> tuple[list[dict], int]:
    """(page of incidents, total matching). The total comes from the same statement (window count)."""
    with get_connection() as conn:
        rows = conn.execute(_SEARCH_SQL, incident_params(filters, limit, offset, triage)).fetchall()
    total = rows[0]["total_count"] if rows else 0
    return [{k: v for k, v in r.items() if k != "total_count"} for r in rows], total


def incident_stats() -> dict:
    with get_connection() as conn:
        return dict(one(conn.execute(_STATS_SQL)))


# ---------------------- Incident Investigation Center ----------------------

class TransitionError(Exception):
    pass


def get_incident(incident_id: int) -> dict | None:
    with get_connection() as conn:
        return conn.execute(f"SELECT {INCIDENT_COLUMNS}, decision FROM incidents WHERE id = %s",  # noqa: S608  # nosec B608 - constant column list
                            (incident_id,)).fetchone()


def get_incident_activity(incident_id: int) -> list[dict]:
    with get_connection() as conn:
        return conn.execute(
            """SELECT id, action, analyst, from_status, to_status, note, created_at
               FROM incident_activity WHERE incident_id = %s ORDER BY created_at, id""",
            (incident_id,),
        ).fetchall()


def get_incident_context(incident: dict) -> tuple[dict, str | None]:
    """Related-incident counts (same provider / same source, 24h) and the provider's Shadow AI status."""
    with get_connection() as conn:
        related = one(conn.execute(
            """SELECT
                 COUNT(*) FILTER (WHERE tool_name = %(tool)s)::int AS same_provider_24h,
                 COUNT(*) FILTER (WHERE user_id = %(user)s)::int AS same_source_24h,
                 COUNT(*) FILTER (WHERE user_id = %(user)s AND status IN ('OPEN','ACKNOWLEDGED','INVESTIGATING'))::int AS same_source_open
               FROM incidents
               WHERE id <> %(id)s AND status <> 'AUTO_CLOSED'
                 AND created_at BETWEEN %(at)s - INTERVAL '24 hours' AND %(at)s + INTERVAL '24 hours'""",
            {"tool": incident["tool_name"], "user": incident["user_id"], "id": incident["id"],
             "at": incident["created_at"]},
        ))
        tool = conn.execute(
            "SELECT status FROM shadow_ai_tools WHERE provider_key = %s ORDER BY id LIMIT 1",
            (incident["tool_name"],),
        ).fetchone()
    return related, (tool["status"] if tool else None)


def transition_incident(incident_id: int, action: str, to_status: str, allowed_from: set[str],
                        analyst: str, note: str | None, resolution_category: str | None) -> dict | None:
    """Atomically move an incident to a new workflow state and log who/why."""
    with get_connection() as conn, conn.transaction():
        row = conn.execute("SELECT id, status FROM incidents WHERE id = %s FOR UPDATE",
                           (incident_id,)).fetchone()
        if row is None:
            return None
        if row["status"] not in allowed_from:
            raise TransitionError(f"Δεν επιτρέπεται {action} από κατάσταση {row['status']}.")
        updated = conn.execute(
            f"""UPDATE incidents SET status = %s, status_updated_at = NOW(),
                        assigned_to = COALESCE(assigned_to, %s),
                        resolution_category = CASE WHEN %s = 'RESOLVED' THEN %s ELSE resolution_category END,
                        resolution_note = CASE WHEN %s = 'RESOLVED' THEN %s ELSE resolution_note END
                    WHERE id = %s RETURNING {INCIDENT_COLUMNS}""",  # noqa: S608  # nosec B608 - constant column list
            (to_status, analyst, to_status, resolution_category, to_status, note, incident_id),
        ).fetchone()
        conn.execute(
            """INSERT INTO incident_activity (incident_id, action, analyst, from_status, to_status, note)
                   VALUES (%s, %s, %s, %s, %s, %s)""",
            (incident_id, action, analyst, row["status"], to_status, note),
        )
        from observability import ledger                                   # lazy: ledger -> security_log -> (no database)
        ledger.record(conn, "incident", action, analyst, f"incident:{incident_id}")
        return updated


def get_intelligence_rows(hours: int, bucket_seconds: int) -> tuple[list[dict], list[dict], list[dict], dict]:
    """Counts per finding type (overall, per time bucket, per provider). Types and counts only.
    Buckets are aligned to the Unix epoch (UTC): bucket = start of the interval in epoch seconds."""
    params = {"hours": hours, "bucket": bucket_seconds}
    with get_connection() as conn:
        type_rows = conn.execute("""
            SELECT f->>'type' AS type,
                   SUM(COALESCE((f->>'count')::int, 1))::int AS findings,
                   COUNT(DISTINCT i.id)::int AS incidents
            FROM incidents i, jsonb_array_elements(i.findings) f
            WHERE i.created_at >= NOW() - make_interval(hours => %(hours)s) GROUP BY 1""", params).fetchall()
        bucket_rows = conn.execute("""
            SELECT (floor(extract(epoch FROM i.created_at) / %(bucket)s) * %(bucket)s)::bigint AS bucket,
                   f->>'type' AS type,
                   SUM(COALESCE((f->>'count')::int, 1))::int AS findings
            FROM incidents i, jsonb_array_elements(i.findings) f
            WHERE i.created_at >= NOW() - make_interval(hours => %(hours)s) GROUP BY 1, 2""", params).fetchall()
        provider_rows = conn.execute("""
            SELECT i.tool_name AS provider, f->>'type' AS type,
                   SUM(COALESCE((f->>'count')::int, 1))::int AS findings
            FROM incidents i, jsonb_array_elements(i.findings) f
            WHERE i.created_at >= NOW() - make_interval(hours => %(hours)s) GROUP BY 1, 2""", params).fetchall()
        totals = one(conn.execute("""
            SELECT COUNT(*)::int AS total,
                   COUNT(*) FILTER (WHERE jsonb_array_length(i.findings) > 0)::int AS with_findings
            FROM incidents i WHERE i.created_at >= NOW() - make_interval(hours => %(hours)s)""", params))
    return type_rows, bucket_rows, provider_rows, totals


# --------------------------- Shadow AI Radar ---------------------------

def get_shadow_catalog() -> list[dict]:
    with get_connection() as conn:
        return conn.execute(
            "SELECT id, provider_key, provider_name, domain FROM shadow_ai_tools ORDER BY provider_name, domain"
        ).fetchall()


def record_shadow_event(domain: str, install_id: str, team_label: str) -> dict | None:
    """Store domain-only telemetry. A ten-second per-install dedupe limits noisy events."""
    install_hash = hashlib.sha256(install_id.encode("utf-8")).hexdigest()
    with get_connection() as conn:
        tool = conn.execute(
            "SELECT id, provider_key, provider_name, domain, status FROM shadow_ai_tools WHERE domain = %s",
            (domain,),
        ).fetchone()
        if not tool:
            return None
        duplicate = conn.execute(
            """SELECT id FROM shadow_ai_events
               WHERE install_id_hash = %s AND tool_id = %s
                 AND observed_at > NOW() - INTERVAL '10 seconds'
               ORDER BY observed_at DESC LIMIT 1""",
            (install_hash, tool["id"]),
        ).fetchone()
        if duplicate:
            return {"recorded": False, "duplicate": True, "provider_name": tool["provider_name"]}
        conn.execute(
            """INSERT INTO shadow_ai_events
               (tool_id, event_type, source, install_id_hash, team_label, status_at_time)
               VALUES (%s, 'domain_visit', 'browser-extension', %s, %s, %s)""",
            (tool["id"], install_hash, team_label, tool["status"]),
        )
        return {"recorded": True, "duplicate": False, "provider_name": tool["provider_name"], "status": tool["status"]}


def get_shadow_inventory() -> list[dict]:
    query = """
        SELECT t.id, t.provider_key, t.provider_name, t.domain, t.category, t.status,
               t.updated_at,
               COUNT(e.id)::int AS total_events,
               COUNT(e.id) FILTER (WHERE e.observed_at >= NOW() - INTERVAL '7 days')::int AS events_7d,
               COUNT(e.id) FILTER (WHERE e.observed_at >= NOW() - INTERVAL '7 days'
                                   AND e.status_at_time = 'UNAPPROVED')::int AS unapproved_events_7d,
               COUNT(DISTINCT e.install_id_hash)::int AS installations,
               MAX(e.observed_at) AS last_seen,
               COALESCE(array_agg(DISTINCT e.team_label) FILTER (WHERE e.team_label <> 'Unassigned'), ARRAY[]::varchar[]) AS teams
        FROM shadow_ai_tools t
        LEFT JOIN shadow_ai_events e ON e.tool_id = t.id
        GROUP BY t.id
        ORDER BY events_7d DESC, t.provider_name ASC;
    """
    with get_connection() as conn:
        return conn.execute(query).fetchall()


def get_shadow_events(limit: int = 100) -> list[dict]:
    query = """
        SELECT e.id, t.provider_name, t.domain, e.team_label, e.source,
               e.status_at_time, e.observed_at
        FROM shadow_ai_events e
        JOIN shadow_ai_tools t ON t.id = e.tool_id
        ORDER BY e.observed_at DESC LIMIT %s;
    """
    with get_connection() as conn:
        return conn.execute(query, (limit,)).fetchall()


def update_shadow_tool_status(tool_id: int, status: str) -> dict | None:
    with get_connection() as conn:
        return conn.execute(
            """UPDATE shadow_ai_tools SET status = %s, updated_at = NOW()
               WHERE id = %s RETURNING id, provider_name, domain, status, updated_at""",
            (status, tool_id),
        ).fetchone()


def seed_demo_shadow_events() -> int:
    """Insert clearly synthetic events for a repeatable hackathon demo."""
    rng = random.Random(20261116)  # noqa: S311 - repeatable synthetic demo data, not security
    teams = ["Engineering", "Finance", "HR", "Customer-Operations", "Marketing"]
    installs = [f"synthetic-install-{i:02d}" for i in range(1, 13)]
    with get_connection() as conn:
        tools = conn.execute("SELECT id, status FROM shadow_ai_tools ORDER BY id").fetchall()
        if not tools:
            return 0
        rows = []
        now = datetime.now(UTC)
        for _ in range(48):
            tool = rng.choice(tools)
            team = rng.choice(teams)
            install = hashlib.sha256(installs[rng.randrange(len(installs))].encode()).hexdigest()
            observed = now - timedelta(minutes=rng.randint(5, 10080))
            status = tool["status"]
            rows.append((tool["id"], install, team, status, observed))
        # psycopg 3: executemany is a cursor method (the connection has only execute).
        conn.cursor().executemany(
            """INSERT INTO shadow_ai_events
               (tool_id, event_type, source, install_id_hash, team_label, status_at_time, observed_at)
               VALUES (%s, 'domain_visit', 'synthetic-demo', %s, %s, %s, %s)""",
            rows,
        )
    return len(rows)
