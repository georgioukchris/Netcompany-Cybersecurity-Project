"""NexGuard accounts: password login, sessions, password reset / invitation by email.

Security notes
- Passwords: scrypt (N=2^14, r=8, p=5: an OWASP setting, equal in cost to N=2^17 p=1 with 16 MiB
  instead of 128 MiB per sign-in) with a per-user salt; compared in constant time. Hashes written
  with an older cost (p=1 before 2.7.x) still verify and are re-hashed at the next sign-in.
- Session / reset tokens: 256-bit random; only their SHA-256 is stored.
- Session cookie: HttpOnly, SameSite=Lax, Secure on HTTPS. Sessions are revoked on logout
  and on password reset.
- Login and reset requests are rate-limited; responses never reveal whether an email exists.
- Sign-in is by password only. Google sign-in was removed in 2.2.0; the app_users.google_sub
  column is kept (unused) so existing databases upgrade without data loss.
"""
import base64
import hashlib
import hmac
import logging
import os
import re
import secrets
import smtplib
import ssl
import threading
import time
from email.message import EmailMessage
from typing import Final, LiteralString

import ledger
import mfa
import state

from database import LAST_SEEN_RESOLUTION_S, get_connection, one

logger = logging.getLogger("nexguard.auth")

# On HTTPS deployments the cookie carries the __Host- prefix: browsers then accept it only with
# Secure, Path=/ and no Domain, so no other host (e.g. a sub-domain) can set or overwrite it.
HTTPS_DEPLOYMENT = (os.getenv("COOKIE_SECURE", "").lower() == "true"
                    or os.getenv("PUBLIC_BASE_URL", "").lower().startswith("https://"))
SESSION_COOKIE = "__Host-ng_session" if HTTPS_DEPLOYMENT else "ng_session"
SESSION_HOURS = 8
REMEMBER_DAYS = 14
RESET_MINUTES = 30
INVITE_HOURS = 72
PASSWORD_MIN = 12
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,189}\.[^@\s]{2,63}$")


# ------------------------------------------------------------------ helpers
def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def normalize_email(email: str) -> str:
    return str(email or "").strip().lower()


def valid_email(email: str) -> bool:
    return bool(EMAIL_RE.match(email)) and len(email) <= 254


def password_problem(password: str) -> str | None:
    if len(password) < PASSWORD_MIN:
        return f"Ο κωδικός πρέπει να έχει τουλάχιστον {PASSWORD_MIN} χαρακτήρες."
    if len(password) > 200:
        return "Ο κωδικός είναι πολύ μεγάλος."
    if password.lower() == password or password.upper() == password or not re.search(r"\d", password):
        return "Ο κωδικός πρέπει να έχει κεφαλαία, πεζά και τουλάχιστον έναν αριθμό."
    if password.lower() in COMMON_PASSWORDS or len(set(password)) < 5:
        return "Ο κωδικός είναι πολύ συνηθισμένος ή προβλέψιμος."
    return None


COMMON_PASSWORDS = {
    "password123", "password1!", "qwerty12345", "welcome123", "admin12345", "letmein123", "changeme123",
    "summer2026!", "winter2026!", "p@ssw0rd123", "abc1234567", "test123456", "nexguard123", "1234567890a",
}


# ------------------------------------------------------------------ passwords
# OWASP Password Storage Cheat Sheet (scrypt): N=2^17 r=8 p=1, or the same cost as N=2^14 r=8 p=5.
# p=5 keeps memory at 16 MiB per hash (128*N*r), so concurrent sign-ins cannot exhaust the container.
_N, _R, _P = 2 ** 14, 8, 5


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    return f"scrypt${_N}${_R}${_P}${_b64(salt)}${_b64(dk)}"


def verify_password(password: str, stored: str | None) -> bool:
    try:
        scheme, n, r, p, salt, dk = (stored or _DUMMY_HASH).split("$")
        if scheme != "scrypt":
            return False
        calc = hashlib.scrypt(password.encode(), salt=_unb64(salt), n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(calc, _unb64(dk)) and stored is not None
    except (ValueError, TypeError):          # malformed stored hash (binascii.Error is a ValueError)
        return False


def needs_rehash(stored: str | None) -> bool:
    """True for a valid scrypt hash written with other parameters than the current ones (e.g. the
    pre-2.7.x p=1): the caller re-hashes it right after a successful sign-in. False for anything
    it cannot read (never touch what was not verified)."""
    try:
        scheme, n, r, p, _salt, _dk = (stored or "").split("$")
        return scheme == "scrypt" and (int(n), int(r), int(p)) != (_N, _R, _P)
    except ValueError:
        return False


_DUMMY_HASH = hash_password(secrets.token_hex(8))  # same work when the user does not exist


# ------------------------------------------------------------------ users
# The account fields every query returns (one list: a new column is added here once).
USER_COLS: Final = "id, email, display_name, role, disabled, password_hash IS NOT NULL AS has_password"


def public_user(u: dict) -> dict:
    return {"id": u["id"], "email": u["email"], "name": u["display_name"], "role": u["role"]}


def get_user_by_email(email: str) -> dict | None:
    with get_connection() as conn:
        return conn.execute(f"SELECT {USER_COLS}, password_hash FROM app_users WHERE email = %s",  # noqa: S608  # nosec B608 - constant column list
                            (normalize_email(email),)).fetchone()




def create_user(email: str, name: str, role: str = "user", password: str | None = None,
                enforce_policy: bool = True) -> dict:
    email = normalize_email(email)
    if not valid_email(email):
        raise ValueError("Μη έγκυρο email.")
    if role not in ("user", "admin"):
        raise ValueError("Ο ρόλος πρέπει να είναι user ή admin.")
    if password is not None and enforce_policy and (msg := password_problem(password)):
        raise ValueError(msg)
    with get_connection() as conn:
        return one(conn.execute(
            f"""INSERT INTO app_users (email, display_name, role, password_hash)
                VALUES (%s, %s, %s, %s) RETURNING {USER_COLS}""",  # noqa: S608  # nosec B608 - constant column list
            (email, (name or email.split("@")[0])[:80], role,
             hash_password(password) if password else None)))


def set_password(user_id: int, password: str) -> None:
    with get_connection() as conn:
        conn.execute("UPDATE app_users SET password_hash = %s WHERE id = %s", (hash_password(password), user_id))




def touch_login(user_id: int) -> None:
    with get_connection() as conn:
        conn.execute("UPDATE app_users SET last_login_at = NOW() WHERE id = %s", (user_id,))


def bootstrap_users() -> None:
    """Create the demo user and the first admin from the environment, then make sure there is an
    administrator. Passwords of existing accounts are never overwritten."""
    # Demo user first: ADMIN_EMAIL may point at the demo account (e.g. ADMIN_EMAIL=test@test.com).
    for prefix, role in (("DEMO_USER", "user"), ("ADMIN", "admin")):
        email = normalize_email(os.getenv(f"{prefix}_EMAIL", ""))
        password = os.getenv(f"{prefix}_PASSWORD", "")
        if not email:
            continue
        try:
            if get_user_by_email(email):
                continue
            if not password:
                logger.warning("%s_EMAIL is set but %s_PASSWORD is empty: the %s account was not created.", prefix, prefix, role)
                continue
            # Every account, including the demo user, must pass the password policy
            # (the old DEMO_ALLOW_WEAK_PASSWORD escape hatch was removed).
            if (problem := password_problem(password)):
                logger.error("%s_PASSWORD rejected (%s): the %s account was not created.", prefix, problem, role)
                continue
            create_user(email, os.getenv(f"{prefix}_NAME", "") or email.split("@")[0], role, password)
            logger.info("Created %s account %s", role, email)
        except Exception as exc:     # start-up must continue; the traceback says what to fix
            logger.warning("Could not create %s account from .env: %s", role, exc, exc_info=True)
    try:
        ensure_first_admin()
    except Exception as exc:         # start-up must continue; the traceback says what to fix
        logger.warning("Could not set the first admin from ADMIN_EMAIL: %s", exc, exc_info=True)


def ensure_first_admin() -> None:
    """While there is no active administrator, the existing account named in ADMIN_EMAIL is made
    admin (role only; the password is not touched). Once an admin exists nothing is changed, so a
    role later changed in the Admin Console is not undone on restart."""
    email = normalize_email(os.getenv("ADMIN_EMAIL", ""))
    if not email:
        return
    user = get_user_by_email(email)
    if user is None or user["role"] == "admin" or user["disabled"]:
        return
    if active_admins_except(user["id"]) > 0:
        return
    # Never promote an account whose configured password is weak (e.g. the old test/test demo user).
    # No password in .env = the account keeps its own, which was set under the policy.
    for prefix in ("ADMIN", "DEMO_USER"):
        configured = os.getenv(f"{prefix}_PASSWORD", "")
        if normalize_email(os.getenv(f"{prefix}_EMAIL", "")) == email and configured and password_problem(configured):
            logger.error("Account %s was NOT made admin: its configured password does not meet the policy.", email)
            return
    update_user(user["id"], role="admin")
    log_activity("system", "ROLE", email, "admin από ADMIN_EMAIL (.env), πρώτη εκκίνηση")
    logger.info("Account %s is now admin (ADMIN_EMAIL, no administrator existed).", email)


# ------------------------------------------------------------------ sessions
def create_session(user_id: int, remember: bool, mfa: bool = False, role: str | None = None) -> tuple[str, int]:
    """New session. Admin sessions never last longer than SESSION_HOURS ("remember me" is for users)
    and record whether the sign-in passed the second step (mfa)."""
    token = new_token()
    max_age = REMEMBER_DAYS * 86400 if remember and role != "admin" else SESSION_HOURS * 3600
    with get_connection() as conn:
        conn.execute("""INSERT INTO user_sessions (token_hash, user_id, expires_at, mfa_at)
                        VALUES (%s, %s, NOW() + make_interval(secs => %s), CASE WHEN %s THEN NOW() END)""",
                     (token_hash(token), user_id, max_age, mfa))
        # housekeeping: drop expired sessions
        conn.execute("DELETE FROM user_sessions WHERE expires_at < NOW()")
    touch_login(user_id)
    return token, max_age


def admin_idle_seconds() -> int:
    """An admin session unused for this long ends (default 30 minutes, 5-480)."""
    try:
        minutes = int(os.getenv("ADMIN_IDLE_MINUTES", "30"))
    except ValueError:
        minutes = 30
    return max(5, min(minutes, 480)) * 60


def session_user(token: str | None) -> dict | None:
    """The signed-in user for a session cookie, or None. Read-only on most requests: last_seen_at
    is refreshed only when older than LAST_SEEN_RESOLUTION_S.
    Admin sessions also end after ADMIN_IDLE_MINUTES without use, and (ADMIN_MFA=required) are
    valid only if their sign-in passed the second step."""
    if not token or len(token) > 100:
        return None
    digest = token_hash(token)
    with get_connection() as conn:
        row = conn.execute(
            """SELECT u.id, u.email, u.display_name, u.role, s.mfa_at IS NOT NULL AS mfa,
                      s.last_seen_at < NOW() - make_interval(secs => %s) AS stale,
                      s.last_seen_at < NOW() - make_interval(secs => %s) AS idle
                 FROM user_sessions s JOIN app_users u ON u.id = s.user_id
                WHERE s.token_hash = %s AND s.expires_at > NOW() AND NOT u.disabled""",
            (LAST_SEEN_RESOLUTION_S, admin_idle_seconds(), digest)).fetchone()
        if row is None:
            return None
        idle, stale = row.pop("idle"), row.pop("stale")
        if row["role"] == "admin" and (idle or (not row["mfa"] and mfa.admin_mfa_required())):
            conn.execute("DELETE FROM user_sessions WHERE token_hash = %s", (digest,))
            return None
        if stale:
            conn.execute("UPDATE user_sessions SET last_seen_at = NOW() WHERE token_hash = %s", (digest,))
        return row


def delete_session(token: str | None) -> None:
    if token:
        with get_connection() as conn:
            conn.execute("DELETE FROM user_sessions WHERE token_hash = %s", (token_hash(token),))


def delete_user_sessions(user_id: int) -> None:
    with get_connection() as conn:
        conn.execute("DELETE FROM user_sessions WHERE user_id = %s", (user_id,))


def delete_other_sessions(user_id: int, keep_token: str | None) -> None:
    """Signs the user out everywhere except this browser (after a password or MFA change)."""
    with get_connection() as conn:
        conn.execute("DELETE FROM user_sessions WHERE user_id = %s AND token_hash <> %s",
                     (user_id, token_hash(keep_token or "")))


def mark_session_mfa(token: str | None) -> None:
    if token:
        with get_connection() as conn:
            conn.execute("UPDATE user_sessions SET mfa_at = NOW() WHERE token_hash = %s", (token_hash(token),))


# ------------------------------------------------------------------ password reset
def create_reset(user_id: int, purpose: str = "reset") -> str:
    """One-time link: 'reset' (forgot password, 30 min) or 'invite' (new account, 72 h).
    Any earlier unused link of the same user stops working."""
    token = new_token()
    minutes = INVITE_HOURS * 60 if purpose == "invite" else RESET_MINUTES
    with get_connection() as conn:
        conn.execute("DELETE FROM password_resets WHERE expires_at < NOW() OR (user_id = %s AND used_at IS NULL)", (user_id,))
        conn.execute("""INSERT INTO password_resets (token_hash, user_id, expires_at, purpose)
                        VALUES (%s, %s, NOW() + make_interval(mins => %s), %s)""", (token_hash(token), user_id, minutes, purpose))
    return token


def reset_password(token: str, password: str) -> dict | None:
    """Uses a reset / invitation link: in ONE transaction the link is consumed, the password set and
    every session of the account ended. Returns {user_id, purpose}, or None for an invalid link
    (then nothing changes). The caller checks the password policy first."""
    if not token or len(token) > 100:
        return None
    with get_connection() as conn, conn.transaction():
        link = conn.execute("""UPDATE password_resets SET used_at = NOW()
                               WHERE token_hash = %s AND used_at IS NULL AND expires_at > NOW()
                               RETURNING user_id, purpose""", (token_hash(token),)).fetchone()
        if link is None:
            return None
        conn.execute("UPDATE app_users SET password_hash = %s WHERE id = %s", (hash_password(password), link["user_id"]))
        conn.execute("DELETE FROM user_sessions WHERE user_id = %s", (link["user_id"],))
    return link


# ------------------------------------------------------------------ user management (Admin Console)
class LastAdminError(ValueError):
    """The change would leave no active administrator."""


def _lock_active_admins(conn) -> set[int]:
    """Inside a transaction: lock the active admins' rows (always in id order, so concurrent callers
    queue instead of deadlocking) and return their ids. Called BEFORE the target row is locked."""
    rows = conn.execute("SELECT id FROM app_users WHERE role = 'admin' AND NOT disabled ORDER BY id FOR UPDATE").fetchall()
    return {r["id"] for r in rows}


def _keep_an_admin(admins: set[int], user_id: int) -> None:
    if user_id in admins and not admins - {user_id}:
        raise LastAdminError("Πρέπει να μείνει τουλάχιστον ένας ενεργός διαχειριστής.")

def log_activity(actor: str, action: str, target_email: str, detail: str | None = None) -> None:
    """Account history (readable, erasable) + the same action in the tamper-evident ledger, atomically."""
    with get_connection() as conn, conn.transaction():
        conn.execute("INSERT INTO account_activity (actor, action, target_email, detail) VALUES (%s, %s, %s, %s)",
                     (actor[:254], action, target_email[:254], (detail or None) and detail[:200]))
        ledger.record(conn, "account", action, actor, target_email)


def list_users() -> list[dict]:
    with get_connection() as conn:
        return conn.execute("""
            SELECT u.id, u.email, u.display_name AS name, u.role, u.disabled, u.created_at, u.last_login_at,
                   u.password_hash IS NOT NULL AS has_password,
                   (SELECT MAX(r.expires_at) FROM password_resets r
                     WHERE r.user_id = u.id AND r.purpose = 'invite' AND r.used_at IS NULL) AS invite_expires_at,
                   (SELECT COUNT(*) FROM user_sessions s WHERE s.user_id = u.id AND s.expires_at > NOW()) AS active_sessions,
                   EXISTS (SELECT 1 FROM user_mfa m WHERE m.user_id = u.id AND m.enabled_at IS NOT NULL) AS mfa
            FROM app_users u ORDER BY u.created_at DESC, u.id DESC""").fetchall()


def recent_activity(limit: int = 30) -> list[dict]:
    with get_connection() as conn:
        return conn.execute("""SELECT actor, action, target_email, detail, created_at FROM account_activity
                               ORDER BY id DESC LIMIT %s""", (limit,)).fetchall()


def get_user(user_id: int) -> dict | None:
    with get_connection() as conn:
        return conn.execute(f"SELECT {USER_COLS} FROM app_users WHERE id = %s", (user_id,)).fetchone()  # noqa: S608  # nosec B608 - constant column list


def active_admins_except(user_id: int) -> int:
    with get_connection() as conn:
        return int(one(conn.execute("SELECT COUNT(*) AS n FROM app_users WHERE role = 'admin' AND NOT disabled AND id <> %s",
                                    (user_id,)))["n"])


def update_user(user_id: int, role: str | None = None, disabled: bool | None = None, name: str | None = None) -> None:
    """Changes what is given. Raises LastAdminError (and changes nothing) if the last active admin
    would lose admin access."""
    with get_connection() as conn, conn.transaction():
        if (role is not None and role != "admin") or disabled is True:      # could remove admin access
            _keep_an_admin(_lock_active_admins(conn), user_id)
        if role is not None:
            conn.execute("UPDATE app_users SET role = %s WHERE id = %s", (role, user_id))
        if disabled is not None:
            conn.execute("UPDATE app_users SET disabled = %s WHERE id = %s", (disabled, user_id))
        if name is not None:
            conn.execute("UPDATE app_users SET display_name = %s WHERE id = %s", (name, user_id))


def erased_label(email: str) -> str:
    """What replaces a deleted user's e-mail in records that are kept (stable, not reversible)."""
    return "deleted-user:" + hashlib.sha256(normalize_email(email).encode()).hexdigest()[:12]


# Every column that can hold a user's e-mail outside app_users. Deleting the user replaces it there
# with erased_label() (GDPR Art. 17), so records stay countable but name nobody. A new column that
# stores an e-mail = one line here (tests/security/test_gdpr.py checks the list against the migrations).
EMAIL_COLUMNS: tuple[tuple[LiteralString, LiteralString], ...] = (
    ("incidents", "user_id"), ("incidents", "assigned_to"), ("incident_activity", "analyst"),
    ("honeytoken_hits", "source"), ("honeytokens", "created_by"),
    ("account_activity", "actor"), ("account_activity", "target_email"),
    ("security_policy_audit", "actor"), ("enrollment_codes", "created_by"), ("extension_installs", "created_by"),
    ("policy_versions", "created_by"),
)
# Before 2.7.0 the analyst of an incident action was stored by display name: those two columns are
# also cleared of the person's display name (an identical name of someone else is anonymised too,
# which errs on the side of privacy).
NAME_COLUMNS: tuple[tuple[LiteralString, LiteralString], ...] = (("incidents", "assigned_to"), ("incident_activity", "analyst"))
_ERASE_SQL: dict[tuple[str, str], LiteralString] = {(t, c): f"UPDATE {t} SET {c} = %s WHERE {c} = %s"  # noqa: S608  # nosec B608 - fixed identifiers
              for t, c in (*EMAIL_COLUMNS, *NAME_COLUMNS)}


def delete_user(user_id: int) -> str | None:
    """Deletes the account and anonymises its e-mail everywhere else, in one transaction.
    Returns the label that replaced the e-mail (None if the user did not exist). Raises
    LastAdminError for the last active admin."""
    with get_connection() as conn, conn.transaction():
        _keep_an_admin(_lock_active_admins(conn), user_id)
        row = conn.execute("SELECT email, display_name FROM app_users WHERE id = %s", (user_id,)).fetchone()
        if row is None:
            return None
        label = erased_label(row["email"])
        for key in EMAIL_COLUMNS:
            conn.execute(_ERASE_SQL[key], (label, row["email"]))
        if (row.get("display_name") or "").strip():
            for key in NAME_COLUMNS:
                conn.execute(_ERASE_SQL[key], (label, row["display_name"]))
        conn.execute("DELETE FROM app_users WHERE id = %s", (user_id,))
    return label


def export_user_data(user_id: int) -> dict | None:
    """Everything NexGuard keeps about one person (GDPR Art. 15 / 20): account, sign-in facts,
    MFA state, their incidents (metadata only, as everywhere) and account history."""
    with get_connection() as conn:
        user = conn.execute("""SELECT id, email, display_name, role, disabled, created_at, last_login_at,
                                      password_hash IS NOT NULL AS has_password FROM app_users WHERE id = %s""",
                            (user_id,)).fetchone()
        if user is None:
            return None
        email = user["email"]
        sessions = conn.execute("""SELECT created_at, last_seen_at, expires_at, mfa_at IS NOT NULL AS mfa
                                     FROM user_sessions WHERE user_id = %s ORDER BY created_at DESC""", (user_id,)).fetchall()
        mfa_row = conn.execute("SELECT enabled_at FROM user_mfa WHERE user_id = %s", (user_id,)).fetchone()
        incidents = conn.execute("""SELECT id, created_at, tool_name, action, risk, findings, status, content_type
                                      FROM incidents WHERE user_id = %s ORDER BY created_at DESC LIMIT 10000""",
                                 (email,)).fetchall()
        activity = conn.execute("""SELECT created_at, actor, action, target_email, detail FROM account_activity
                                     WHERE actor = %s OR target_email = %s ORDER BY created_at DESC LIMIT 5000""",
                                (email, email)).fetchall()
    return {"account": dict(user), "mfa_enabled_at": mfa_row["enabled_at"] if mfa_row else None,
            "sessions": sessions, "incidents": incidents, "account_activity": activity,
            "note": "Δεν αποθηκεύονται κείμενα prompts, αρχεία, ονόματα αρχείων ή ευαίσθητες τιμές."}


# ------------------------------------------------------------------ rate limiting (per process)
class RateLimiter:
    """At most `limit` hits per key in a sliding window of `window_s` seconds, in memory.

    Memory is bounded: only hit() stores a key (checking an unknown key stores nothing), a key whose
    hits have all expired is dropped, and above `max_keys` keys the expired ones are swept and then the
    least recently hit are dropped. Otherwise sign-in attempts with random e-mails would grow it forever."""

    def __init__(self, limit: int, window_s: int, max_keys: int = 100_000, name: str | None = None):
        self.limit, self.window, self.max_keys, self.name = limit, window_s, max_keys, name
        self.hits: dict[str, list[float]] = {}
        self.lock = threading.Lock()

    def _shared(self):
        """A named limiter counts in the shared state store when it is persistent (several workers);
        otherwise in this process (the bounded dict below)."""
        if self.name is None:
            return None
        store = state.get_store()
        return store if store.persistent else None

    def _recent(self, key: str, now: float) -> list[float]:
        hits = [t for t in self.hits.get(key, ()) if now - t < self.window]
        if hits:
            self.hits[key] = hits
        else:
            self.hits.pop(key, None)
        return hits

    def _sweep(self, now: float) -> None:
        for key in [k for k, v in self.hits.items() if now - v[-1] >= self.window]:
            del self.hits[key]
        if len(self.hits) > self.max_keys:          # still too many: keep the most recently hit
            keep = sorted(self.hits, key=lambda k: self.hits[k][-1])[-(self.max_keys * 9 // 10):]
            self.hits = {k: self.hits[k] for k in keep}

    def blocked(self, key: str) -> bool:
        if shared := self._shared():
            return shared.hits(f"rl:{self.name}", key, self.window) >= self.limit
        with self.lock:
            return len(self._recent(key, time.monotonic())) >= self.limit

    def hit(self, key: str) -> None:
        if shared := self._shared():
            shared.hits(f"rl:{self.name}", key, self.window, add=True)
            return
        with self.lock:
            now = time.monotonic()
            self.hits[key] = [*self._recent(key, now), now]
            if len(self.hits) > self.max_keys:
                self._sweep(now)

    def clear(self, key) -> None:
        if shared := self._shared():
            shared.clear_hits(f"rl:{self.name}", key)
            return
        with self.lock:
            self.hits.pop(key, None)


# Wrong passwords / codes. The tight limit is per account AND client IP, so somebody who knows an
# admin's email cannot lock that admin out from elsewhere; a looser per-account limit stops
# distributed guessing, and a per-IP limit stops one client trying many accounts.
login_by_pair = RateLimiter(5, 15 * 60, name="login_pair")      # 5 per (account, IP) / 15 min
login_by_email = RateLimiter(50, 15 * 60, name="login_email")   # 50 per account from all IPs / 15 min
login_by_ip = RateLimiter(30, 15 * 60, name="login_ip")         # 30 per IP over all accounts / 15 min


def login_blocked(email: str, ip: str) -> bool:
    return login_by_pair.blocked(f"{email}|{ip}") or login_by_email.blocked(email) or login_by_ip.blocked(ip)


def login_failed(email: str, ip: str) -> None:
    login_by_pair.hit(f"{email}|{ip}")
    login_by_email.hit(email)
    login_by_ip.hit(ip)


def login_succeeded(email: str, ip: str) -> None:
    login_by_pair.clear(f"{email}|{ip}")


reset_by_email = RateLimiter(3, 60 * 60, name="reset_email")   # forgot-password e-mails per account / hour
reset_by_ip = RateLimiter(20, 15 * 60, name="reset_ip")


# ------------------------------------------------------------------ email
def mail_configured() -> bool:
    return bool(os.getenv("SMTP_HOST"))


def send_mail(to: str, subject: str, body: str) -> bool:
    host = os.getenv("SMTP_HOST")
    if not host:
        return False
    msg = EmailMessage()
    msg["From"] = os.getenv("SMTP_FROM") or os.getenv("SMTP_USER") or "nexguard@localhost"
    msg["To"], msg["Subject"] = to, subject
    msg.set_content(body)
    port = int(os.getenv("SMTP_PORT", "587"))
    try:
        if port == 465:
            server = smtplib.SMTP_SSL(host, port, context=ssl.create_default_context(), timeout=10)
        else:
            server = smtplib.SMTP(host, port, timeout=10)
            if os.getenv("SMTP_STARTTLS", "true").lower() != "false":
                server.starttls(context=ssl.create_default_context())
        with server:
            if smtp_user := os.getenv("SMTP_USER"):
                server.login(smtp_user, os.getenv("SMTP_PASSWORD", ""))
            server.send_message(msg)
        return True
    except (smtplib.SMTPException, OSError) as exc:     # OSError: DNS, refused, TLS, timeout
        logger.warning("E-mail (reset / invitation) could not be sent: %s", type(exc).__name__)
        return False
