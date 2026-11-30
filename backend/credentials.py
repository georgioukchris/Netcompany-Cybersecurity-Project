"""Per-install extension credentials (replaces the old shared SHADOW_INGEST_TOKEN).

Flow
  1. An admin creates a one-time ENROLMENT CODE bound to a team (valid 24 h, shown once).
  2. The extension exchanges the code for its own credential:  ngx1.<install_uid>.<secret>
  3. Every extension request sends  Authorization: Bearer ngx1.<install_uid>.<secret>
  4. The credential expires (30 days) and is ROTATED by the extension; the previous secret
     stops working immediately. Presenting an already-rotated secret again is treated as
     theft (token reuse) and the install is revoked.
  5. Admins can revoke any install at any time.

Only SHA-256 hashes of codes and secrets are stored. Comparisons are constant-time.
This module is pure (no database), so the security logic is unit-testable.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

PREFIX = "ngx1"
CREDENTIAL_DAYS = 30
ROTATE_BEFORE_DAYS = 7
ENROLL_CODE_HOURS = 24
# Requests already in flight when the extension rotates its credential still carry the old
# secret. They are accepted for this short window; after it, the old secret means theft.
ROTATION_GRACE_SECONDS = 120
UID_RE = re.compile(r"^[A-Za-z0-9_-]{16,40}$")
SECRET_RE = re.compile(r"^[A-Za-z0-9_-]{40,100}$")
CODE_RE = re.compile(r"^[A-Z0-9]{4}(?:-[A-Z0-9]{4}){3}$")
_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"     # no 0/O/1/I confusion


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def new_enrollment_code() -> str:
    raw = "".join(secrets.choice(_CODE_ALPHABET) for _ in range(16))   # ~80 bits
    return "-".join(raw[i:i + 4] for i in range(0, 16, 4))


def normalize_code(code: str) -> str | None:
    code = re.sub(r"\s", "", str(code or "")).upper()
    return code if CODE_RE.match(code) else None


def new_install_uid() -> str:
    return secrets.token_urlsafe(18)          # 24 chars


def new_secret() -> str:
    return secrets.token_urlsafe(32)          # 256 bits


def format_credential(uid: str, secret: str) -> str:
    return f"{PREFIX}.{uid}.{secret}"


@dataclass(frozen=True)
class ParsedCredential:
    uid: str
    secret: str


def parse_credential(value: str | None) -> ParsedCredential | None:
    """Accepts 'Bearer ngx1.<uid>.<secret>' or the bare credential; None if malformed."""
    if not value or len(value) > 200:
        return None
    value = value.strip()
    if value.lower().startswith("bearer "):
        value = value[7:].strip()
    parts = value.split(".")
    if len(parts) != 3 or parts[0] != PREFIX:
        return None
    uid, secret = parts[1], parts[2]
    if not UID_RE.match(uid) or not SECRET_RE.match(secret):
        return None
    return ParsedCredential(uid, secret)


class CredentialError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code     # invalid | revoked | expired | reused


def check_install(row: dict | None, secret: str, now: datetime | None = None) -> str:
    """Decide on a presented secret against the install row.
    Returns "ok" or "rotate" (valid but close to expiry); raises CredentialError.
    'reused' means the secret matches the PREVIOUS (rotated-away) secret: the caller must revoke."""
    now = now or datetime.now(timezone.utc)
    if row is None:
        raise CredentialError("invalid")
    presented = sha256(secret)
    if row.get("revoked_at") is not None:
        raise CredentialError("revoked")
    if hmac.compare_digest(presented, row["secret_hash"]):
        if row["expires_at"] <= now:
            raise CredentialError("expired")
        if row["expires_at"] - now < timedelta(days=ROTATE_BEFORE_DAYS):
            return "rotate"
        return "ok"
    previous = row.get("previous_secret_hash")
    if previous and hmac.compare_digest(presented, previous):
        rotated_at = row.get("rotated_at")
        if (rotated_at is not None and timedelta(0) <= now - rotated_at <= timedelta(seconds=ROTATION_GRACE_SECONDS)
                and row["expires_at"] > now):
            return "ok"                       # in-flight request from just before the rotation
        raise CredentialError("reused")
    raise CredentialError("invalid")


def credential_expiry(now: datetime | None = None) -> datetime:
    return (now or datetime.now(timezone.utc)) + timedelta(days=CREDENTIAL_DAYS)


def code_is_usable(row: dict | None, now: datetime | None = None) -> bool:
    now = now or datetime.now(timezone.utc)
    return bool(row) and row.get("used_at") is None and row["expires_at"] > now
