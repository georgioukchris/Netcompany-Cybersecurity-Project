"""Database layer of the compliance engine (database/migrations/0006_compliance.sql).

Rules every function follows:
  * tenant isolation: every statement filters by tenant_id; ids from the client are never trusted alone
    (an id of another tenant behaves exactly like a missing id: None / 404, no information leak);
  * every accountable change is written in ONE transaction with its history row and its audit-ledger entry
    (ledger.record, kind "compliance"): a change is never committed without its trail;
  * people are app_users ids; only display names of tenant members are ever returned.
"""
from __future__ import annotations

import re
from datetime import UTC, date, datetime, timedelta
from typing import Any

from psycopg.types.json import Jsonb

from observability import ledger
from compliance import evidence as ev
from compliance import records, registry
from compliance.model import COMPLIANCE_ADMIN, ROLES, SENSITIVE
from core.database import get_connection, one


# ------------------------------------------------------------------------------------------ tenants
def tenants_of(user_id: int) -> list[dict[str, Any]]:
    with get_connection() as conn:
        return conn.execute(
            """SELECT t.slug, t.name, array_agg(m.role ORDER BY m.role) AS roles
               FROM compliance_members m JOIN compliance_tenants t ON t.id = m.tenant_id
               WHERE m.user_id = %s GROUP BY t.slug, t.name ORDER BY t.slug""", (user_id,)).fetchall()


def membership(slug: str, user_id: int) -> tuple[dict[str, Any], set[str]] | None:
    with get_connection() as conn:
        rows = conn.execute(
            """SELECT t.id, t.slug, t.name, t.settings, m.role FROM compliance_tenants t
               JOIN compliance_members m ON m.tenant_id = t.id WHERE t.slug = %s AND m.user_id = %s""",
            (slug, user_id)).fetchall()
    if not rows:
        return None
    tenant = {k: rows[0][k] for k in ("id", "slug", "name", "settings")}
    return tenant, {r["role"] for r in rows}


def bootstrap_default_admins() -> int:
    """A fresh installation: the platform admins become compliance_admin of the default tenant, once,
    only while that tenant has no member at all (afterwards membership is managed in the app)."""
    with get_connection() as conn:
        tenant = conn.execute("SELECT id FROM compliance_tenants WHERE slug = 'default'").fetchone()
        if tenant is None or conn.execute("SELECT 1 FROM compliance_members WHERE tenant_id = %s LIMIT 1",
                                          (tenant["id"],)).fetchone():
            return 0
        rows = conn.execute(
            """INSERT INTO compliance_members (tenant_id, user_id, role)
               SELECT %s, id, 'compliance_admin' FROM app_users WHERE role = 'admin' AND NOT disabled
               ON CONFLICT DO NOTHING RETURNING user_id""", (tenant["id"],)).fetchall()
        return len(rows)


def create_tenant(slug: str, name: str, first_admin_id: int, actor: dict[str, Any]) -> dict[str, Any] | None:
    """None when the slug is taken."""
    with get_connection() as conn:
        row = conn.execute("""INSERT INTO compliance_tenants (slug, name) VALUES (%s, %s) ON CONFLICT (slug) DO NOTHING
                              RETURNING id, slug, name""", (slug, name)).fetchone()
        if row is None:
            return None
        conn.execute("INSERT INTO compliance_members (tenant_id, user_id, role, granted_by) VALUES (%s, %s, %s, %s)",
                     (row["id"], first_admin_id, COMPLIANCE_ADMIN, actor["id"]))
        ledger.record(conn, "compliance", "TENANT_CREATED", actor["email"], f"tenant:{slug}")
    return row


def members(tenant_id: int) -> list[dict[str, Any]]:
    with get_connection() as conn:
        return conn.execute(
            """SELECT u.id AS user_id, u.display_name, u.email, array_agg(m.role ORDER BY m.role) AS roles
               FROM compliance_members m JOIN app_users u ON u.id = m.user_id
               WHERE m.tenant_id = %s GROUP BY u.id, u.display_name, u.email ORDER BY u.display_name""",
            (tenant_id,)).fetchall()


def member_names(tenant_id: int) -> dict[int, str]:
    with get_connection() as conn:
        rows = conn.execute("""SELECT DISTINCT u.id, u.display_name FROM compliance_members m
                               JOIN app_users u ON u.id = m.user_id WHERE m.tenant_id = %s""", (tenant_id,)).fetchall()
    return {r["id"]: r["display_name"] for r in rows}


def is_member(tenant_id: int, user_id: int) -> bool:
    with get_connection() as conn:
        return conn.execute("SELECT 1 FROM compliance_members WHERE tenant_id = %s AND user_id = %s LIMIT 1",
                            (tenant_id, user_id)).fetchone() is not None


def grant(tenant_id: int, email: str, role: str, actor: dict[str, Any]) -> bool:
    if role not in ROLES:
        raise ValueError(role)
    with get_connection() as conn:
        user = conn.execute("SELECT id FROM app_users WHERE lower(email) = lower(%s) AND NOT disabled", (email,)).fetchone()
        if user is None:
            return False
        conn.execute("""INSERT INTO compliance_members (tenant_id, user_id, role, granted_by) VALUES (%s, %s, %s, %s)
                        ON CONFLICT DO NOTHING""", (tenant_id, user["id"], role, actor["id"]))
        ledger.record(conn, "compliance", "ROLE_GRANTED", actor["email"], f"tenant:{tenant_id}:{role}:{email}")
    return True


def revoke(tenant_id: int, user_id: int, role: str, actor: dict[str, Any]) -> str:
    """'ok' | 'missing' | 'last_admin' (the last compliance_admin of a tenant cannot be removed)."""
    with get_connection() as conn:
        if role == COMPLIANCE_ADMIN:
            admins = conn.execute("""SELECT user_id FROM compliance_members WHERE tenant_id = %s AND role = %s
                                     FOR UPDATE""", (tenant_id, COMPLIANCE_ADMIN)).fetchall()
            if [a["user_id"] for a in admins] == [user_id]:
                return "last_admin"
        cur = conn.execute("DELETE FROM compliance_members WHERE tenant_id = %s AND user_id = %s AND role = %s",
                           (tenant_id, user_id, role))
        if not cur.rowcount:
            return "missing"
        ledger.record(conn, "compliance", "ROLE_REVOKED", actor["email"], f"tenant:{tenant_id}:{role}:user:{user_id}")
    return "ok"


def update_settings(tenant_id: int, settings: dict[str, Any], actor: dict[str, Any]) -> None:
    with get_connection() as conn:
        conn.execute("UPDATE compliance_tenants SET settings = %s WHERE id = %s", (Jsonb(settings), tenant_id))
        ledger.record(conn, "compliance", "SETTINGS_CHANGED", actor["email"], f"tenant:{tenant_id}")


# ------------------------------------------------------------------------------------------ profile
def profile(tenant_id: int) -> dict[str, Any] | None:
    with get_connection() as conn:
        return conn.execute("""SELECT version, facts, created_by, created_at FROM compliance_profiles
                               WHERE tenant_id = %s ORDER BY version DESC LIMIT 1""", (tenant_id,)).fetchone()


def save_profile(tenant_id: int, facts: dict[str, Any], actor: dict[str, Any]) -> int:
    with get_connection() as conn:
        conn.execute("SELECT id FROM compliance_tenants WHERE id = %s FOR UPDATE", (tenant_id,))
        version = one(conn.execute("SELECT COALESCE(MAX(version), 0) + 1 AS v FROM compliance_profiles WHERE tenant_id = %s",
                                   (tenant_id,)))["v"]
        conn.execute("INSERT INTO compliance_profiles (tenant_id, version, facts, created_by) VALUES (%s, %s, %s, %s)",
                     (tenant_id, version, Jsonb(facts), actor["id"]))
        ledger.record(conn, "compliance", "PROFILE_SAVED", actor["email"], f"tenant:{tenant_id}:v{version}")
    return version


# ------------------------------------------------------------------------------------------ applicability
def applicability(tenant_id: int) -> dict[str, dict[str, Any]]:
    """Latest decision per framework."""
    with get_connection() as conn:
        rows = conn.execute(
            """SELECT DISTINCT ON (framework) id, framework, applicable, reasoning, engine_result, profile_version,
                      state, decided_by, decided_at, approved_by, approved_at
               FROM compliance_applicability WHERE tenant_id = %s ORDER BY framework, id DESC""", (tenant_id,)).fetchall()
    return {r["framework"]: r for r in rows}


def decide_applicability(tenant_id: int, framework: str, applicable: bool, reasoning: str, engine_result: dict[str, Any],
                         profile_version: int | None, actor: dict[str, Any]) -> int:
    with get_connection() as conn:
        row = one(conn.execute(
            """INSERT INTO compliance_applicability (tenant_id, framework, applicable, reasoning, engine_result,
                                                     profile_version, decided_by)
               VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id""",
            (tenant_id, framework, applicable, reasoning, Jsonb(engine_result), profile_version, actor["id"])))
        ledger.record(conn, "compliance", "APPLICABILITY_PROPOSED", actor["email"], f"tenant:{tenant_id}:{framework}:{applicable}")
    return row["id"]


def review_applicability(tenant_id: int, decision_id: int, approve: bool, actor: dict[str, Any]) -> str:
    """'ok' | 'missing' | 'not_pending' | 'own' (four-eyes: the person who decided cannot approve)."""
    with get_connection() as conn:
        row = conn.execute("""SELECT id, framework, state, decided_by FROM compliance_applicability
                              WHERE id = %s AND tenant_id = %s FOR UPDATE""", (decision_id, tenant_id)).fetchone()
        if row is None:
            return "missing"
        if row["state"] != "proposed":
            return "not_pending"
        if row["decided_by"] == actor["id"]:
            return "own"
        conn.execute("""UPDATE compliance_applicability SET state = %s, approved_by = %s, approved_at = NOW()
                        WHERE id = %s AND tenant_id = %s""", ("approved" if approve else "rejected", actor["id"], decision_id, tenant_id))
        ledger.record(conn, "compliance", "APPLICABILITY_" + ("APPROVED" if approve else "REJECTED"), actor["email"],
                      f"tenant:{tenant_id}:{row['framework']}")
    return "ok"


# ------------------------------------------------------------------------------------------ catalogue reviews
def catalog_reviews(tenant_id: int) -> dict[str, dict[str, Any]]:
    with get_connection() as conn:
        rows = conn.execute(
            """SELECT DISTINCT ON (framework) framework, catalog_version, checksum, decision, note, reviewed_by, reviewed_at
               FROM compliance_catalog_reviews WHERE tenant_id = %s ORDER BY framework, id DESC""", (tenant_id,)).fetchall()
    return {r["framework"]: r for r in rows}


def review_catalog(tenant_id: int, framework: str, version: str, checksum: str, approve: bool, note: str,
                   actor: dict[str, Any]) -> None:
    with get_connection() as conn:
        conn.execute("""INSERT INTO compliance_catalog_reviews (tenant_id, framework, catalog_version, checksum, decision,
                                                                note, reviewed_by)
                        VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                     (tenant_id, framework, version, checksum, "approved" if approve else "rejected", note[:2000], actor["id"]))
        ledger.record(conn, "compliance", "CATALOG_" + ("APPROVED" if approve else "REJECTED"), actor["email"],
                      f"tenant:{tenant_id}:{framework}:{version}:{checksum[:16]}")


# ------------------------------------------------------------------------------------------ requirement status
def statuses(tenant_id: int) -> dict[str, dict[str, Any]]:
    with get_connection() as conn:
        rows = conn.execute("""SELECT requirement_id, status, requirement_version, risk, owner_id, due_date, note,
                                      updated_by, updated_at FROM compliance_requirement_status WHERE tenant_id = %s""",
                            (tenant_id,)).fetchall()
    return {r["requirement_id"]: r for r in rows}


def verified_evidence(tenant_id: int, requirement_id: str | None = None) -> dict[str, list[dict[str, Any]]]:
    with get_connection() as conn:
        rows = conn.execute(
            """SELECT id, requirement_id, author_id, reviewer_id, expires_at FROM compliance_evidence
               WHERE tenant_id = %s AND verification = 'verified' AND (%s::text IS NULL OR requirement_id = %s)""",
            (tenant_id, requirement_id, requirement_id)).fetchall()
    out: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        out.setdefault(r["requirement_id"], []).append(r)
    return out


def set_status(tenant_id: int, requirement_id: str, requirement_version: int, status: str, *, risk: str | None,
               owner_id: int | None, due_date: date | None, note: str, actor: dict[str, Any]) -> None:
    with get_connection() as conn:
        prev = conn.execute("""SELECT status FROM compliance_requirement_status WHERE tenant_id = %s AND requirement_id = %s
                               FOR UPDATE""", (tenant_id, requirement_id)).fetchone()
        conn.execute(
            """INSERT INTO compliance_requirement_status (tenant_id, requirement_id, status, requirement_version, risk,
                                                          owner_id, due_date, note, updated_by, updated_at)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, NOW())
               ON CONFLICT (tenant_id, requirement_id) DO UPDATE SET status = EXCLUDED.status,
                   requirement_version = EXCLUDED.requirement_version, risk = EXCLUDED.risk, owner_id = EXCLUDED.owner_id,
                   due_date = EXCLUDED.due_date, note = EXCLUDED.note, updated_by = EXCLUDED.updated_by, updated_at = NOW()""",
            (tenant_id, requirement_id, status, requirement_version, risk, owner_id, due_date, note[:4000], actor["id"]))
        conn.execute("""INSERT INTO compliance_status_history (tenant_id, requirement_id, from_status, to_status,
                                                               requirement_version, note, actor_id)
                        VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                     (tenant_id, requirement_id, prev["status"] if prev else None, status, requirement_version, note[:4000],
                      actor["id"]))
        ledger.record(conn, "compliance", "STATUS_" + status[:30], actor["email"], f"tenant:{tenant_id}:{requirement_id}")


def status_history(tenant_id: int, requirement_id: str) -> list[dict[str, Any]]:
    with get_connection() as conn:
        return conn.execute("""SELECT from_status, to_status, requirement_version, note, actor_id, at
                               FROM compliance_status_history WHERE tenant_id = %s AND requirement_id = %s
                               ORDER BY id DESC LIMIT 200""", (tenant_id, requirement_id)).fetchall()


# ------------------------------------------------------------------------------------------ records
RECORD_COLUMNS = "id, register, data, state, version, created_by, created_at, updated_by, updated_at, retention_until"


INVESTIGATION_STATES = ("authorized", "in_progress")


def _current_investigations(today: date | None) -> list[tuple[int, int, dict[str, Any]]]:
    """(record id, tenant id, data) of the default organisation's authorised investigations (gr_investigations,
    approved four-eyes in the register's workflow) whose period covers today."""
    today = today or datetime.now(UTC).date()
    with get_connection() as conn:
        rows = conn.execute(
            """SELECT r.id, r.tenant_id, r.data FROM compliance_records r JOIN compliance_tenants t ON t.id = r.tenant_id
               WHERE t.slug = 'default' AND r.register = 'gr_investigations' AND r.state = ANY(%s)
               ORDER BY r.id DESC LIMIT 200""", (list(INVESTIGATION_STATES),)).fetchall()
    current = []
    for row in rows:
        data = row["data"] or {}
        try:
            start, end = date.fromisoformat(data.get("period_from", "")), date.fromisoformat(data.get("period_to", ""))
        except ValueError:
            continue
        if start <= today <= end:
            current.append((row["id"], row["tenant_id"], data))
    return current


def authorised_investigation(incident_id: int, today: date | None = None) -> int | None:
    """The current authorised investigation that names this incident (incident_ids is a free list
    such as "12, 15 #19"), or None."""
    return next((rid for rid, _, data in _current_investigations(today)
                 if str(incident_id) in re.findall(r"\d+", str(data.get("incident_ids") or ""))), None)


def investigation_for_person(person: str, today: date | None = None) -> int | None:
    """The current authorised investigation whose subject is this person (the source identifier shown in
    the incident queue, e.g. "team:Finance" or an e-mail), or None. subject_ref is stored encrypted."""
    wanted = person.strip().casefold()
    spec = registry.load().registers["gr_investigations"]
    for rid, tenant_id, data in _current_investigations(today):
        subject = records.unseal(spec, tenant_id, data, frozenset({SENSITIVE})).get("subject_ref") or ""
        if wanted and str(subject).strip().casefold() == wanted:
            return rid
    return None


def list_records(tenant_id: int, register: str, limit: int = 500) -> list[dict[str, Any]]:
    with get_connection() as conn:
        sql = f"SELECT {RECORD_COLUMNS} FROM compliance_records WHERE tenant_id = %s AND register = %s ORDER BY id DESC LIMIT %s"  # noqa: S608  # nosec B608 - constant columns
        return conn.execute(sql, (tenant_id, register, limit)).fetchall()


def open_cases(tenant_id: int, registers: list[str]) -> list[dict[str, Any]]:
    with get_connection() as conn:
        sql = f"SELECT {RECORD_COLUMNS} FROM compliance_records WHERE tenant_id = %s AND register = ANY(%s) ORDER BY id DESC LIMIT 1000"  # noqa: S608  # nosec B608 - constant columns
        return conn.execute(sql, (tenant_id, registers)).fetchall()


def get_record(tenant_id: int, record_id: int) -> dict[str, Any] | None:
    with get_connection() as conn:
        return conn.execute(f"SELECT {RECORD_COLUMNS} FROM compliance_records WHERE id = %s AND tenant_id = %s",  # noqa: S608  # nosec B608
                            (record_id, tenant_id)).fetchone()


def create_record(tenant_id: int, register: str, data: dict[str, Any], state: str, retention_days: int | None,
                  actor: dict[str, Any]) -> int:
    until = (datetime.now(UTC).date() + timedelta(days=retention_days)) if retention_days else None
    with get_connection() as conn:
        row = one(conn.execute("""INSERT INTO compliance_records (tenant_id, register, data, state, created_by, updated_by,
                                                                  retention_until)
                                  VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id""",
                               (tenant_id, register, Jsonb(data), state, actor["id"], actor["id"], until)))
        conn.execute("""INSERT INTO compliance_record_events (tenant_id, record_id, action, to_state, actor_id)
                        VALUES (%s, %s, 'created', %s, %s)""", (tenant_id, row["id"], state, actor["id"]))
        ledger.record(conn, "compliance", "RECORD_CREATED", actor["email"], f"tenant:{tenant_id}:{register}:{row['id']}")
    return row["id"]


def update_record(tenant_id: int, record_id: int, expected_version: int, data: dict[str, Any], actor: dict[str, Any]) -> str:
    """Optimistic concurrency: 'ok' | 'missing' | 'conflict' (someone saved in between)."""
    with get_connection() as conn:
        cur = conn.execute("""UPDATE compliance_records SET data = data || %s, version = version + 1, updated_by = %s,
                                     updated_at = NOW()
                              WHERE id = %s AND tenant_id = %s AND version = %s RETURNING register""",
                           (Jsonb(data), actor["id"], record_id, tenant_id, expected_version))
        row = cur.fetchone()
        if row is None:
            exists = conn.execute("SELECT 1 FROM compliance_records WHERE id = %s AND tenant_id = %s",
                                  (record_id, tenant_id)).fetchone()
            return "conflict" if exists else "missing"
        conn.execute("""INSERT INTO compliance_record_events (tenant_id, record_id, action, actor_id)
                        VALUES (%s, %s, 'updated', %s)""", (tenant_id, record_id, actor["id"]))
        ledger.record(conn, "compliance", "RECORD_UPDATED", actor["email"], f"tenant:{tenant_id}:{row['register']}:{record_id}")
    return "ok"


def move_record(tenant_id: int, record_id: int, from_state: str, to_state: str, actor: dict[str, Any]) -> bool:
    with get_connection() as conn:
        row = conn.execute("""UPDATE compliance_records SET state = %s, version = version + 1, updated_by = %s, updated_at = NOW()
                              WHERE id = %s AND tenant_id = %s AND state = %s RETURNING register""",
                           (to_state, actor["id"], record_id, tenant_id, from_state)).fetchone()
        if row is None:
            return False
        conn.execute("""INSERT INTO compliance_record_events (tenant_id, record_id, action, from_state, to_state, actor_id)
                        VALUES (%s, %s, 'transition', %s, %s, %s)""", (tenant_id, record_id, from_state, to_state, actor["id"]))
        ledger.record(conn, "compliance", "RECORD_" + to_state.upper()[:30], actor["email"],
                      f"tenant:{tenant_id}:{row['register']}:{record_id}")
    return True


def record_events(tenant_id: int, record_id: int) -> list[dict[str, Any]]:
    with get_connection() as conn:
        return conn.execute("""SELECT action, from_state, to_state, actor_id, at FROM compliance_record_events
                               WHERE tenant_id = %s AND record_id = %s ORDER BY id""", (tenant_id, record_id)).fetchall()


# ------------------------------------------------------------------------------------------ evidence
EVIDENCE_COLUMNS = ("id, framework, requirement_id, control_id, evidence_type, title, current_version, chain_head, "
                    "verification, author_id, reviewer_id, reviewed_at, expires_at, retention_until, created_at")


def list_evidence(tenant_id: int, requirement_id: str | None = None) -> list[dict[str, Any]]:
    with get_connection() as conn:
        sql = f"SELECT {EVIDENCE_COLUMNS} FROM compliance_evidence WHERE tenant_id = %s AND (%s::text IS NULL OR requirement_id = %s) ORDER BY id DESC LIMIT 1000"  # noqa: S608  # nosec B608 - constant columns
        return conn.execute(sql, (tenant_id, requirement_id, requirement_id)).fetchall()


def get_evidence(tenant_id: int, evidence_id: int) -> dict[str, Any] | None:
    with get_connection() as conn:
        row = conn.execute(f"SELECT {EVIDENCE_COLUMNS} FROM compliance_evidence WHERE id = %s AND tenant_id = %s",  # noqa: S608  # nosec B608
                           (evidence_id, tenant_id)).fetchone()
        if row is None:
            return None
        row["versions"] = conn.execute(
            """SELECT version, body, content_hash, prev_hash, chain_hash, created_by, created_at
               FROM compliance_evidence_versions WHERE evidence_id = %s AND tenant_id = %s ORDER BY version""",
            (evidence_id, tenant_id)).fetchall()
    return row


def _append_version(conn, tenant_id: int, evidence_id: int, body: dict[str, Any], actor: dict[str, Any]) -> str:
    head = one(conn.execute("""SELECT current_version, chain_head FROM compliance_evidence
                               WHERE id = %s AND tenant_id = %s FOR UPDATE""", (evidence_id, tenant_id)))
    version = head["current_version"] + 1
    prev = head["chain_head"] or ev.GENESIS
    now = datetime.now(UTC)
    body_hash = ev.content_hash(body)
    chain = ev.chain_hash(prev, tenant_id=tenant_id, evidence_id=evidence_id, version=version, body_hash=body_hash,
                          author_id=actor["id"], created_at=now)
    conn.execute("""INSERT INTO compliance_evidence_versions (tenant_id, evidence_id, version, body, content_hash, prev_hash,
                                                              chain_hash, created_by, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                 (tenant_id, evidence_id, version, Jsonb(body), body_hash, prev, chain, actor["id"], now))
    # A new version needs a new review: the verification of the old content does not carry over.
    conn.execute("""UPDATE compliance_evidence SET current_version = %s, chain_head = %s, verification = 'unverified',
                           reviewer_id = NULL, reviewed_at = NULL WHERE id = %s AND tenant_id = %s""",
                 (version, chain, evidence_id, tenant_id))
    ledger.record(conn, "compliance", "EVIDENCE_VERSION", actor["email"],
                  f"tenant:{tenant_id}:evidence:{evidence_id}:v{version}:{chain[:16]}")
    return chain


def create_evidence(tenant_id: int, *, framework: str, requirement_id: str, control_id: str | None, evidence_type: str,
                    title: str, body: dict[str, Any], expires_at: date | None, retention_days: int,
                    actor: dict[str, Any]) -> int:
    with get_connection() as conn:
        row = one(conn.execute(
            """INSERT INTO compliance_evidence (tenant_id, framework, requirement_id, control_id, evidence_type, title,
                                                author_id, expires_at, retention_until)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
            (tenant_id, framework, requirement_id, control_id, evidence_type, title[:200], actor["id"], expires_at,
             datetime.now(UTC).date() + timedelta(days=retention_days))))
        _append_version(conn, tenant_id, row["id"], body, actor)
    return row["id"]


def add_evidence_version(tenant_id: int, evidence_id: int, body: dict[str, Any], actor: dict[str, Any]) -> bool:
    with get_connection() as conn:
        if conn.execute("SELECT 1 FROM compliance_evidence WHERE id = %s AND tenant_id = %s",
                        (evidence_id, tenant_id)).fetchone() is None:
            return False
        _append_version(conn, tenant_id, evidence_id, body, actor)
    return True


def review_evidence(tenant_id: int, evidence_id: int, decision: str, actor: dict[str, Any]) -> bool:
    with get_connection() as conn:
        row = conn.execute("""UPDATE compliance_evidence SET verification = %s, reviewer_id = %s, reviewed_at = NOW()
                              WHERE id = %s AND tenant_id = %s AND author_id IS DISTINCT FROM %s RETURNING requirement_id""",
                           (decision, actor["id"], evidence_id, tenant_id, actor["id"])).fetchone()
        if row is None:
            return False
        ledger.record(conn, "compliance", "EVIDENCE_" + decision.upper(), actor["email"],
                      f"tenant:{tenant_id}:evidence:{evidence_id}:{row['requirement_id']}")
    return True


# ------------------------------------------------------------------------------------------ remediation
def list_remediations(tenant_id: int) -> list[dict[str, Any]]:
    with get_connection() as conn:
        return conn.execute("""SELECT id, requirement_id, title, state, risk, owner_id, due_date, created_at, closed_at
                               FROM compliance_remediations WHERE tenant_id = %s ORDER BY state, due_date NULLS LAST, id""",
                            (tenant_id,)).fetchall()


def create_remediation(tenant_id: int, requirement_id: str, title: str, risk: str | None, owner_id: int | None,
                       due_date: date | None, actor: dict[str, Any]) -> int:
    with get_connection() as conn:
        row = one(conn.execute("""INSERT INTO compliance_remediations (tenant_id, requirement_id, title, risk, owner_id,
                                                                       due_date, created_by)
                                  VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id""",
                               (tenant_id, requirement_id, title[:200], risk, owner_id, due_date, actor["id"])))
        ledger.record(conn, "compliance", "REMEDIATION_CREATED", actor["email"], f"tenant:{tenant_id}:{requirement_id}:{row['id']}")
    return row["id"]


def set_remediation_state(tenant_id: int, remediation_id: int, state: str, actor: dict[str, Any]) -> bool:
    with get_connection() as conn:
        row = conn.execute("""UPDATE compliance_remediations SET state = %s,
                                     closed_at = CASE WHEN %s IN ('done', 'cancelled') THEN NOW() ELSE NULL END
                              WHERE id = %s AND tenant_id = %s RETURNING requirement_id""",
                           (state, state, remediation_id, tenant_id)).fetchone()
        if row is None:
            return False
        ledger.record(conn, "compliance", "REMEDIATION_" + state.upper(), actor["email"], f"tenant:{tenant_id}:{remediation_id}")
    return True


# ------------------------------------------------------------------------------------------ assessments
def save_assessment(tenant_id: int, scope: str, summary: dict[str, Any], snapshot: list[dict[str, Any]],
                    actor: dict[str, Any]) -> int:
    with get_connection() as conn:
        row = one(conn.execute("""INSERT INTO compliance_assessments (tenant_id, scope, summary, snapshot, created_by)
                                  VALUES (%s, %s, %s, %s, %s) RETURNING id""",
                               (tenant_id, scope, Jsonb(summary), Jsonb(snapshot), actor["id"])))
        ledger.record(conn, "compliance", "ASSESSMENT_SAVED", actor["email"], f"tenant:{tenant_id}:{scope}:{row['id']}")
    return row["id"]


def assessments(tenant_id: int, limit: int = 50) -> list[dict[str, Any]]:
    with get_connection() as conn:
        return conn.execute("""SELECT id, scope, summary, created_by, created_at FROM compliance_assessments
                               WHERE tenant_id = %s ORDER BY created_at DESC LIMIT %s""", (tenant_id, limit)).fetchall()


# ------------------------------------------------------------------------------------------ retention
def purge_expired() -> dict[str, int]:
    """Evidence and records whose retention period has passed (whole items, with their versions)."""
    with get_connection() as conn:
        evidence_removed = conn.execute("DELETE FROM compliance_evidence WHERE retention_until < CURRENT_DATE").rowcount or 0
        records_removed = conn.execute("DELETE FROM compliance_records WHERE retention_until < CURRENT_DATE").rowcount or 0
        if evidence_removed or records_removed:
            ledger.record(conn, "compliance", "RETENTION_PURGE", "system",
                          f"evidence:{evidence_removed}:records:{records_removed}")
    return {"compliance_evidence": evidence_removed, "compliance_records": records_removed}
