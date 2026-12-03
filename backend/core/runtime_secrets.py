"""Secrets from files (Docker secrets / the bootstrap volume) and the database URL from its parts.

`docker compose up --build` on a fresh clone has no .env: the one-shot `bootstrap` service
(bootstrap_secrets.py) generates strong random secrets into a private volume, one file each, and the
services read them through NAME_FILE variables. This module turns those files into the environment
variables the rest of the backend already reads, so nothing else changes:

* NAME empty and NAME_FILE set  ->  NAME = contents of the file (stripped). A value given directly
  (e.g. from .env) always wins: the file is only a fallback.
* DATABASE_URL empty            ->  built from DB_HOST / DB_PORT / POSTGRES_DB / APP_DB_USER and
  APP_DB_PASSWORD (password URL-quoted). The owner password is never used here.

apply() is idempotent and is called before anything reads the environment (main.py, database.py).
It never logs a secret value; an unreadable file is reported by NAME only and the variable stays
empty, so config_check refuses to start (fail closed) instead of running without the secret.
"""
from __future__ import annotations

import logging
import os
from collections.abc import MutableMapping
from urllib.parse import quote

logger = logging.getLogger("nexguard.secrets")

# Every secret the backend may receive as a file. A new one = one name here.
FILE_BACKED = (
    "APP_DB_PASSWORD", "DATA_ENCRYPTION_KEY", "DATA_ENCRYPTION_KEY_OLD", "SIGNING_KEY",
    "ADMIN_PASSWORD", "ADMIN_API_TOKEN", "METRICS_TOKEN", "GEMINI_API_KEY", "SMTP_PASSWORD",
)
MAX_SECRET_FILE_BYTES = 4096


def _read(path: str) -> str | None:
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_SECRET_FILE_BYTES + 1)
    except OSError:
        return None
    if len(raw) > MAX_SECRET_FILE_BYTES:
        return None
    try:
        return raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        return None


def apply(env: MutableMapping[str, str] | None = None) -> list[str]:
    """Fill NAME from NAME_FILE where NAME is empty, then DATABASE_URL from its parts.
    Returns the names that were loaded from files (names only, never values)."""
    env = os.environ if env is None else env
    loaded = []
    for name in FILE_BACKED:
        path = (env.get(f"{name}_FILE") or "").strip()
        if not path or (env.get(name) or "").strip():
            continue
        value = _read(path)
        if value is None:
            if os.path.exists(path):
                logger.error("%s_FILE is set but the file cannot be read: %s stays unset.", name, name)
            continue
        if value:
            env[name] = value
            loaded.append(name)
    if not (env.get("DATABASE_URL") or "").strip() and (env.get("DB_HOST") or "").strip() \
            and (env.get("APP_DB_PASSWORD") or "").strip():
        user = (env.get("APP_DB_USER") or "nexguard_app").strip()
        database = (env.get("POSTGRES_DB") or "ai_shield").strip()
        port = (env.get("DB_PORT") or "5432").strip()
        env["DATABASE_URL"] = (f"postgresql://{quote(user, safe='')}:{quote(env['APP_DB_PASSWORD'], safe='')}"
                               f"@{env['DB_HOST'].strip()}:{port}/{quote(database, safe='')}")
        loaded.append("DATABASE_URL")
    return loaded


# Applied on import, so `import runtime_secrets` as the first import of main.py is enough.
apply()
