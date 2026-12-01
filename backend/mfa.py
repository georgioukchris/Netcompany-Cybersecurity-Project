"""Two-step sign-in with an authenticator app (TOTP, RFC 6238) and single-use recovery codes.

ADMIN_MFA=required (default): every administrator signs in with password + code; an admin without
MFA is taken through the set-up at sign-in. ADMIN_MFA=optional: MFA is offered, not forced. Any
user may turn it on for their own account.

Storage: the TOTP secret (it must be readable to check codes) encrypted with AES-GCM under
DATA_ENCRYPTION_KEY (crypto_box.py; the key is not in the database or the backups), the last
accepted time step (a code works once), recovery codes only as SHA-256. The pending sign-in between the password
and the code is an in-memory challenge (5 minutes, 5 attempts), like the Safe Redirect handoffs:
several backend processes would need a shared store.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import threading
import time
from urllib.parse import quote

import crypto_box
import security_log
from database import get_connection, one

ISSUER = "NexGuard"
DIGITS = 6
PERIOD = 30
WINDOW = 1                      # accept the previous / next 30 s step (clock drift)
RECOVERY_CODES = 8
CHALLENGE_TTL_S = 300
CHALLENGE_ATTEMPTS = 5


def admin_mfa_required() -> bool:
    return os.getenv("ADMIN_MFA", "required").strip().lower() != "optional"


def config_problems(env: dict[str, str]) -> list[str]:
    value = (env.get("ADMIN_MFA") or "required").strip().lower()
    return [] if value in {"required", "optional"} else ["ADMIN_MFA πρέπει να είναι required ή optional"]


# ------------------------------------------------------------------ TOTP (pure)
def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret: str) -> bytes:
    s = secret.strip().replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def code_at(secret: str, step: int) -> str:
    digest = hmac.new(_key(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10 ** DIGITS).zfill(DIGITS)


def matching_step(secret: str, code: str, now: float | None = None, after_step: int = -1) -> int | None:
    """The time step the code belongs to (within WINDOW), if it is later than after_step."""
    code = "".join(ch for ch in str(code) if ch.isdigit())
    if len(code) != DIGITS:
        return None
    current = int((time.time() if now is None else now) // PERIOD)
    for step in range(current - WINDOW, current + WINDOW + 1):
        if step > after_step and hmac.compare_digest(code_at(secret, step), code):
            return step
    return None


def otpauth_uri(secret: str, account: str) -> str:
    label = quote(f"{ISSUER}:{account}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={ISSUER}&algorithm=SHA1&digits={DIGITS}&period={PERIOD}"


def new_recovery_codes() -> list[str]:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return ["-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(2)) for _ in range(RECOVERY_CODES)]


def _code_hash(code: str) -> str:
    return hashlib.sha256(code.strip().upper().replace(" ", "").encode()).hexdigest()


# ------------------------------------------------------------------ storage
def status(user_id: int) -> dict:
    with get_connection() as conn:
        row = conn.execute("SELECT enabled_at FROM user_mfa WHERE user_id = %s", (user_id,)).fetchone()
        left = one(conn.execute("SELECT COUNT(*) AS n FROM user_mfa_recovery WHERE user_id = %s AND used_at IS NULL",
                                (user_id,)))["n"]
    return {"enabled": bool(row and row["enabled_at"]), "recovery_codes_left": left if row and row["enabled_at"] else 0}


def is_enabled(user_id: int) -> bool:
    return status(user_id)["enabled"]


def _aad(user_id: int) -> str:
    return f"user_mfa:{user_id}"


def _secret(user_id: int, stored: str, conn) -> str:
    """Decrypted secret; legacy plaintext or old-key values are re-encrypted in place."""
    secret = crypto_box.decrypt(stored, _aad(user_id))
    if crypto_box.needs_rewrite(stored, _aad(user_id)):
        conn.execute("UPDATE user_mfa SET secret = %s WHERE user_id = %s", (crypto_box.encrypt(secret, _aad(user_id)), user_id))
    return secret


def _readable_secret(user_id: int, stored: str, conn) -> str | None:
    """Like _secret, but a value no key can open (key lost / damaged row) gives None instead of an
    error: that user's TOTP stops matching (recovery codes still work) and nothing else is affected."""
    try:
        return _secret(user_id, stored, conn)
    except crypto_box.DecryptError:
        security_log.event("mfa_secret_unreadable", user_id=user_id)
        return None


def start_setup(user_id: int) -> str:
    """A new (not yet active) secret, stored encrypted; replaces any unfinished set-up.
    Active MFA is not touched (ValueError)."""
    secret = new_secret()
    sealed = crypto_box.encrypt(secret, _aad(user_id))
    with get_connection() as conn:
        row = conn.execute("""INSERT INTO user_mfa (user_id, secret) VALUES (%s, %s)
                              ON CONFLICT (user_id) DO UPDATE SET secret = EXCLUDED.secret, last_step = -1
                              WHERE user_mfa.enabled_at IS NULL
                              RETURNING user_id""", (user_id, sealed)).fetchone()
    if row is None:                  # the conflict row was active: nothing replaced
        raise ValueError("already_enabled")
    return secret


def confirm_setup(user_id: int, code: str) -> list[str] | None:
    """Activates MFA when the code matches the pending secret; returns the recovery codes (shown once)."""
    with get_connection() as conn:
        row = conn.execute("SELECT secret, enabled_at FROM user_mfa WHERE user_id = %s FOR UPDATE", (user_id,)).fetchone()
        if not row or row["enabled_at"] is not None:
            return None
        secret = _readable_secret(user_id, row["secret"], conn)
        step = matching_step(secret, code) if secret else None
        if step is None:
            return None
        codes = new_recovery_codes()
        conn.execute("UPDATE user_mfa SET enabled_at = NOW(), last_step = %s WHERE user_id = %s", (step, user_id))
        conn.execute("DELETE FROM user_mfa_recovery WHERE user_id = %s", (user_id,))
        for c in codes:
            conn.execute("INSERT INTO user_mfa_recovery (user_id, code_hash) VALUES (%s, %s)", (user_id, _code_hash(c)))
    return codes


def verify(user_id: int, code: str) -> str | None:
    """'totp' or 'recovery' when the code is valid (a TOTP step or a recovery code works once), else None."""
    with get_connection() as conn:
        row = conn.execute("SELECT secret, last_step FROM user_mfa WHERE user_id = %s AND enabled_at IS NOT NULL FOR UPDATE",
                           (user_id,)).fetchone()
        if not row:
            return None
        secret = _readable_secret(user_id, row["secret"], conn)
        step = matching_step(secret, code, after_step=row["last_step"]) if secret else None
        if step is not None:
            conn.execute("UPDATE user_mfa SET last_step = %s WHERE user_id = %s", (step, user_id))
            return "totp"
        used = conn.execute("""UPDATE user_mfa_recovery SET used_at = NOW()
                               WHERE user_id = %s AND code_hash = %s AND used_at IS NULL RETURNING id""",
                            (user_id, _code_hash(code))).fetchone()
        return "recovery" if used else None


def reencrypt_all() -> int:
    """Start-up: encrypt legacy plaintext secrets / move them to the current key. Returns how many."""
    changed = 0
    with get_connection() as conn:
        for row in conn.execute("SELECT user_id, secret FROM user_mfa").fetchall():
            # One unreadable row must not stop the service from starting: it is reported and skipped.
            if crypto_box.needs_rewrite(row["secret"], _aad(row["user_id"])) and \
                    _readable_secret(row["user_id"], row["secret"], conn) is not None:
                changed += 1
    return changed


def disable(user_id: int) -> None:
    with get_connection() as conn:
        conn.execute("DELETE FROM user_mfa_recovery WHERE user_id = %s", (user_id,))
        conn.execute("DELETE FROM user_mfa WHERE user_id = %s", (user_id,))


# ------------------------------------------------------------------ pending sign-ins
_lock = threading.Lock()
_challenges: dict[str, dict] = {}


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_challenge(user_id: int, remember: bool, next_path: str | None, setup: bool) -> str:
    token = secrets.token_urlsafe(32)
    now = time.monotonic()
    with _lock:
        for k in [k for k, v in _challenges.items() if v["expires"] < now]:
            del _challenges[k]
        if len(_challenges) > 5000:
            del _challenges[min(_challenges, key=lambda k: _challenges[k]["expires"])]
        _challenges[_digest(token)] = {"user_id": user_id, "remember": remember, "next": next_path,
                                       "setup": setup, "attempts": 0, "expires": now + CHALLENGE_TTL_S}
    return token


def get_challenge(token: str) -> dict | None:
    """The pending sign-in, counting this attempt; None when unknown, expired or out of attempts."""
    with _lock:
        c = _challenges.get(_digest(token or ""))
        if not c or c["expires"] < time.monotonic() or c["attempts"] >= CHALLENGE_ATTEMPTS:
            _challenges.pop(_digest(token or ""), None)
            return None
        c["attempts"] += 1
        return dict(c)


def end_challenge(token: str) -> None:
    with _lock:
        _challenges.pop(_digest(token or ""), None)
