"""Database layer for per-install extension credentials and the security-policy audit log.
The decision logic lives in credentials.py (pure, unit-tested)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import credentials as cred
from database import LAST_SEEN_RESOLUTION_S, get_connection

INSTALL_COLS = """id, install_uid, secret_hash, previous_secret_hash, rotated_at, team_label, label, created_by,
    created_at, last_seen_at, expires_at, revoked_at, revoked_reason, guard_state, extension_version"""


def create_enrollment_code(team_label: str, created_by: str) -> tuple[str, datetime]:
    code = cred.new_enrollment_code()
    expires = datetime.now(timezone.utc) + timedelta(hours=cred.ENROLL_CODE_HOURS)
    with get_connection() as conn:
        conn.execute("DELETE FROM enrollment_codes WHERE expires_at < NOW() - INTERVAL '7 days'")
        conn.execute("""INSERT INTO enrollment_codes (code_hash, team_label, created_by, expires_at)
                        VALUES (%s, %s, %s, %s)""", (cred.sha256(code), team_label, created_by[:254], expires))
    return code, expires


def enroll(code: str, extension_version: str | None) -> tuple[dict, str] | None:
    """Atomically consume a code and create an install. Returns (install_row, credential) or None."""
    norm = cred.normalize_code(code)
    if not norm:
        return None
    uid, secret = cred.new_install_uid(), cred.new_secret()
    with get_connection() as conn:
        with conn.transaction():
            row = conn.execute("""UPDATE enrollment_codes SET used_at = NOW()
                                  WHERE code_hash = %s AND used_at IS NULL AND expires_at > NOW()
                                  RETURNING team_label, created_by""", (cred.sha256(norm),)).fetchone()
            if row is None:
                return None
            install = conn.execute(
                """INSERT INTO extension_installs (install_uid, secret_hash, team_label, created_by,
                        expires_at, extension_version)
                    VALUES (%s, %s, %s, %s, %s, %s) RETURNING id, install_uid, secret_hash, previous_secret_hash, rotated_at, team_label, label, created_by,
    created_at, last_seen_at, expires_at, revoked_at, revoked_reason, guard_state, extension_version""",
                (uid, cred.sha256(secret), row["team_label"], row["created_by"], cred.credential_expiry(),
                 (extension_version or "")[:20] or None)).fetchone()
            conn.execute("UPDATE enrollment_codes SET install_id = %s WHERE code_hash = %s",
                         (install["id"], cred.sha256(norm)))
    return install, cred.format_credential(uid, secret)


def get_install_by_uid(uid: str) -> dict | None:
    with get_connection() as conn:
        return conn.execute("""SELECT id, install_uid, secret_hash, previous_secret_hash, rotated_at, team_label, label, created_by,
    created_at, last_seen_at, expires_at, revoked_at, revoked_reason, guard_state, extension_version FROM extension_installs WHERE install_uid = %s""",
                            (uid,)).fetchone()


def get_install(install_id: int) -> dict | None:
    """Public facts of one install for the incident view (no secret hashes)."""
    with get_connection() as conn:
        return conn.execute("""SELECT id, install_uid, team_label, extension_version, last_seen_at, revoked_at,
                                      revoked_reason FROM extension_installs WHERE id = %s""", (install_id,)).fetchone()


def touch_install(install_id: int, guard_state: str | None = None, version: str | None = None) -> None:
    """Heartbeat of an extension install. Written only when something changed or last_seen_at is
    older than LAST_SEEN_RESOLUTION_S: an UPDATE that matches no row writes nothing."""
    version = (version or "")[:20] or None
    with get_connection() as conn:
        conn.execute("""UPDATE extension_installs SET last_seen_at = NOW(),
                            guard_state = COALESCE(%s, guard_state),
                            extension_version = COALESCE(%s, extension_version)
                        WHERE id = %s
                          AND (last_seen_at IS NULL
                               OR last_seen_at < NOW() - make_interval(secs => %s)
                               OR guard_state IS DISTINCT FROM COALESCE(%s, guard_state)
                               OR extension_version IS DISTINCT FROM COALESCE(%s, extension_version))""",
                     (guard_state, version, install_id, LAST_SEEN_RESOLUTION_S, guard_state, version))


def rotate(install_id: int, current_hash: str) -> tuple[str, datetime] | None:
    """New secret; the current one becomes 'previous' (reuse => revocation)."""
    secret = cred.new_secret()
    expires = cred.credential_expiry()
    with get_connection() as conn:
        row = conn.execute("""UPDATE extension_installs
                              SET previous_secret_hash = secret_hash, secret_hash = %s, expires_at = %s, rotated_at = NOW()
                              WHERE id = %s AND secret_hash = %s AND revoked_at IS NULL
                              RETURNING install_uid""", (cred.sha256(secret), expires, install_id, current_hash)).fetchone()
    if row is None:
        return None
    return cred.format_credential(row["install_uid"], secret), expires


def revoke(install_id: int, reason: str) -> dict | None:
    with get_connection() as conn:
        return conn.execute("""UPDATE extension_installs SET revoked_at = COALESCE(revoked_at, NOW()),
                                    revoked_reason = COALESCE(revoked_reason, %s)
                                WHERE id = %s RETURNING id, install_uid, secret_hash, previous_secret_hash, rotated_at, team_label, label, created_by,
    created_at, last_seen_at, expires_at, revoked_at, revoked_reason, guard_state, extension_version""", (reason[:120], install_id)).fetchone()


def list_installs() -> list[dict]:
    with get_connection() as conn:
        return conn.execute("""SELECT id, install_uid, team_label, label, created_by, created_at, last_seen_at,
                                      expires_at, revoked_at, revoked_reason, guard_state, extension_version
                               FROM extension_installs ORDER BY created_at DESC LIMIT 500""").fetchall()


def audit(actor: str, action: str, target: str, detail: str | None = None) -> None:
    """Security-policy audit trail (enrolments, revocations, policy changes). Never values or prompts."""
    with get_connection() as conn:
        conn.execute("""INSERT INTO security_policy_audit (actor, action, target, detail)
                        VALUES (%s, %s, %s, %s)""", (actor[:254], action[:40], target[:120], (detail or None) and detail[:300]))


def recent_audit(limit: int = 100) -> list[dict]:
    with get_connection() as conn:
        return conn.execute("""SELECT actor, action, target, detail, created_at FROM security_policy_audit
                               ORDER BY id DESC LIMIT %s""", (limit,)).fetchall()
