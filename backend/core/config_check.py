"""Start-up validation of secrets and security settings. The API refuses to start with
placeholder, short or known-default secrets (secure defaults, fail closed)."""
from __future__ import annotations

import os
import re
from datetime import UTC, date, datetime, timedelta
from urllib.parse import unquote, urlparse

from observability import alerts
from observability import security_log
from identity import mfa
from core import retention

MIN_SECRET_LEN = 32
KNOWN_WEAK = {
    "change_this_admin_token", "change_this_local_password", "my_token", "change_me", "changeme", "test",
    "password", "admin", "secret", "local_test_key", "dev_password", "dev_password_123",
    "replace_with_a_long_random_admin_token", "replace_with_a_long_random_database_password",
    "replace_with_a_long_random_extension_token",
}
PLACEHOLDER_RE = re.compile(r"^(?:change|replace|your|example|placeholder|xxx|<)", re.I)

REQUIRED_SECRETS = ("POSTGRES_PASSWORD",)
ALWAYS_REQUIRED = ("DATA_ENCRYPTION_KEY",)   # encryption at rest (crypto_box.py)
OPTIONAL_SECRETS = ("ADMIN_API_TOKEN",)       # automation token: optional, but strong if set


def today_utc() -> date:
    """Today's date in UTC (the token expiry is a calendar date; the server clock's zone must not matter)."""
    return datetime.now(UTC).date()


class ConfigError(RuntimeError):
    pass


def secret_problem(name: str, value: str | None) -> str | None:
    if not value:
        return f"{name} δεν έχει οριστεί"
    if value.strip().lower() in KNOWN_WEAK or PLACEHOLDER_RE.match(value.strip()):
        return f"{name} έχει προεπιλεγμένη/placeholder τιμή"
    if len(value) < MIN_SECRET_LEN:
        return f"{name} πρέπει να έχει τουλάχιστον {MIN_SECRET_LEN} χαρακτήρες"
    if len(set(value)) < 10:
        return f"{name} έχει πολύ χαμηλή εντροπία"
    return None


ADMIN_TOKEN_MAX_DAYS = 90


def admin_token_expiry(env: dict[str, str] | None = None) -> date | None:
    raw = ((os.environ if env is None else env).get("ADMIN_API_TOKEN_EXPIRES") or "").strip()
    try:
        return date.fromisoformat(raw) if raw else None
    except ValueError:
        return None


def admin_token_problems(env: dict[str, str]) -> list[str]:
    """The read-only automation token bypasses MFA, so it must expire: ADMIN_API_TOKEN_EXPIRES
    (YYYY-MM-DD) at most ADMIN_TOKEN_MAX_DAYS ahead. An expired token only stops working (no refusal
    to start), so an expiry never takes the whole service down."""
    if not env.get("ADMIN_API_TOKEN"):
        return []
    expires = admin_token_expiry(env)
    if expires is None:
        return [("Με ADMIN_API_TOKEN απαιτείται ADMIN_API_TOKEN_EXPIRES (ημερομηνία ΕΕΕΕ-ΜΜ-ΗΗ, το πολύ "
                 f"{ADMIN_TOKEN_MAX_DAYS} μέρες μπροστά)")]
    if expires > today_utc() + timedelta(days=ADMIN_TOKEN_MAX_DAYS):
        return [f"ADMIN_API_TOKEN_EXPIRES πρέπει να είναι το πολύ {ADMIN_TOKEN_MAX_DAYS} μέρες μπροστά"]
    return []


def _ed25519_key_ok(raw: str) -> bool:
    import base64
    import binascii
    try:
        return len(base64.b64decode(raw, validate=True)) == 32
    except (binascii.Error, ValueError):
        return False


def _secret_problems(env: dict[str, str]) -> list[str]:
    problems = []
    # The database password actually used: the one in DATABASE_URL (Docker: the limited app role),
    # otherwise POSTGRES_PASSWORD (single-account setups without Docker).
    url_password = urlparse(env.get("DATABASE_URL", "")).password
    if url_password is not None:
        problems.append(secret_problem("Ο κωδικός της βάσης στο DATABASE_URL", unquote(url_password)))
    else:
        problems += [secret_problem(name, env.get(name)) for name in REQUIRED_SECRETS]
    problems += [secret_problem(name, env.get(name)) for name in ALWAYS_REQUIRED]
    if env.get("DATA_ENCRYPTION_KEY_OLD"):
        problems.append(secret_problem("DATA_ENCRYPTION_KEY_OLD", env["DATA_ENCRYPTION_KEY_OLD"]))
    if env.get("DB_MIGRATE", "true").lower() == "false" and env.get("POSTGRES_PASSWORD"):
        problems.append("Το backend δεν πρέπει να έχει τον κωδικό του ιδιοκτήτη της βάσης (POSTGRES_PASSWORD) "
                        "όταν DB_MIGRATE=false: χρησιμοποιεί μόνο τον περιορισμένο ρόλο του DATABASE_URL")
    problems += [secret_problem(name, env.get(name)) for name in OPTIONAL_SECRETS if env.get(name)]
    return problems


def _removed_setting_problems(env: dict[str, str]) -> list[str]:
    """Settings of removed features: refused, so nobody relies on a behaviour that no longer exists."""
    problems = []
    if env.get("SHADOW_INGEST_TOKEN"):
        problems.append("SHADOW_INGEST_TOKEN δεν υποστηρίζεται πλέον: κάθε extension παίρνει δικά του, ανακλήσιμα "
                        "credentials μέσω enrolment code (Admin Console → Extensions)")
    if env.get("DEMO_ALLOW_WEAK_PASSWORD", "").lower() == "true":
        problems.append("DEMO_ALLOW_WEAK_PASSWORD δεν υποστηρίζεται πλέον (αδύναμοι κωδικοί δεν επιτρέπονται)")
    return problems


def _state_problems(env: dict[str, str]) -> list[str]:
    # Pending MFA sign-ins, Safe Redirect links, rate limits and alert de-duplication live in the state
    # store (state.py). In memory (the default) several worker processes would fail at random; with
    # STATE_BACKEND=postgres they are shared, so several workers / containers are fine.
    problems = []
    backend = (env.get("STATE_BACKEND") or "memory").strip().lower()
    if backend not in ("memory", "postgres"):
        problems.append("STATE_BACKEND πρέπει να είναι memory ή postgres")
    workers = (env.get("WEB_CONCURRENCY") or "1").strip()
    if workers not in ("", "1") and backend != "postgres":
        problems.append("WEB_CONCURRENCY > 1 χρειάζεται STATE_BACKEND=postgres: αλλιώς οι εκκρεμείς συνδέσεις MFA, "
                        "οι σύνδεσμοι Safe Redirect και τα όρια ρυθμού κρατιούνται στη μνήμη κάθε process")
    if env.get("METRICS_TOKEN"):
        problems.append(secret_problem("METRICS_TOKEN", env["METRICS_TOKEN"]))
    return problems


def _signing_problems(env: dict[str, str]) -> list[str]:
    problems = []
    if (raw := (env.get("SIGNING_KEY") or "").strip()) and not _ed25519_key_ok(raw):
        problems.append("SIGNING_KEY πρέπει να είναι 32 bytes σε base64 (make env το δημιουργεί)")
    if any(k.strip() and not _ed25519_key_ok(k.strip()) for k in (env.get("SIGNING_PUBLIC_KEYS_OLD") or "").split(",")):
        problems.append("SIGNING_PUBLIC_KEYS_OLD: κάθε κλειδί πρέπει να είναι δημόσιο Ed25519 (32 bytes, base64)")
    return problems


def _subsystem_problems(env: dict[str, str]) -> list[str]:
    """Each subsystem validates its own settings (alerts, security log, MFA, retention)."""
    problems = list(alerts.config_problems(env))
    try:
        security_log.syslog_target(env.get("SECURITY_LOG_SYSLOG"))
    except ValueError as exc:
        problems.append(str(exc))
    problems.extend(mfa.config_problems(env))
    try:
        retention.parse_days(env.get("DATA_RETENTION_DAYS"))
    except ValueError as exc:
        problems.append(str(exc))
    return problems


def _public_address_problems(env: dict[str, str]) -> list[str]:
    problems = []
    # E-mailed links (invitations, password reset) must point at the real address, never at whatever
    # Host header a request carried.
    if env.get("SMTP_HOST") and not env.get("PUBLIC_BASE_URL", "").startswith(("https://", "http://localhost",
                                                                                 "http://127.0.0.1")):
        problems.append("Με SMTP_HOST απαιτείται PUBLIC_BASE_URL (https://… της εγκατάστασης): οι σύνδεσμοι στα email "
                        "δεν φτιάχνονται από το Host του αιτήματος")
    problems.extend(admin_token_problems(env))
    if env.get("DEBUG", "").lower() == "true" and env.get("PUBLIC_BASE_URL", "").startswith("https://"):
        problems.append("DEBUG=true δεν επιτρέπεται σε δημόσια (HTTPS) εγκατάσταση")
    return problems


def validate_environment(env: dict[str, str] | None = None) -> list[str]:
    """Returns the list of problems (empty = OK). One check per concern, in this order."""
    env = dict(os.environ) if env is None else env
    checks = (_secret_problems, _removed_setting_problems, _state_problems, _signing_problems, _subsystem_problems,
              _public_address_problems, production_problems)
    return [p for check in checks for p in check(env) if p]


DEPLOYMENT_MODES = ("development", "production")


def production_problems(env: dict[str, str]) -> list[str]:
    """NEXGUARD_ENV=production: the settings a public deployment cannot run without. Development (the
    default of `docker compose up`) is unchanged; its secrets are still strong (generated), never defaults."""
    mode = (env.get("NEXGUARD_ENV") or "development").strip().lower()
    if mode not in DEPLOYMENT_MODES:
        return ["NEXGUARD_ENV πρέπει να είναι development ή production"]
    if mode != "production":
        return []
    problems = []
    if not (env.get("SIGNING_KEY") or "").strip():
        problems.append("NEXGUARD_ENV=production: απαιτείται SIGNING_KEY (υπογεγραμμένες αποφάσεις για το extension)")
    if env.get("DEBUG", "").lower() == "true":
        problems.append("NEXGUARD_ENV=production: DEBUG=true δεν επιτρέπεται")
    if env.get("FILE_SCAN_ALLOW_UNLIMITED", "").lower() == "true":
        problems.append("NEXGUARD_ENV=production: FILE_SCAN_ALLOW_UNLIMITED=true δεν επιτρέπεται")
    if not env.get("PUBLIC_BASE_URL", "").startswith("https://"):
        problems.append("NEXGUARD_ENV=production: απαιτείται PUBLIC_BASE_URL=https://… (cookies Secure, σωστοί σύνδεσμοι)")
    return problems


def enforce(env: dict[str, str] | None = None) -> None:
    problems = validate_environment(env)
    if problems:
        raise ConfigError("Μη ασφαλής ρύθμιση — ο server δεν ξεκινά:\n  - " + "\n  - ".join(problems))
