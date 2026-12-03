"""One-shot secrets bootstrap for `docker compose up --build` (the `bootstrap` service).

Why a volume and not environment variables: Docker Compose interpolates ${VARS} BEFORE any container
starts, so no container can "generate" an environment variable for the others. Instead this script
writes one file per secret into the private `nexguard_secrets` volume, and each service reads only the
files it needs through NAME_FILE variables (PostgreSQL natively, the backend via runtime_secrets.py).

Rules (fail closed, idempotent, safe to interrupt):
* A value given in .env (passed in as an environment variable) is the source of truth: its file is
  (re)written with it, so existing installations keep their passwords and keys unchanged.
* Otherwise an EXISTING file is kept as it is (the database volume and the encrypted MFA secrets depend
  on it); a MISSING file gets a new cryptographically random value (secrets module).
* Writes are atomic (temp file + rename), so an interrupted run leaves either the old file or the new one;
  the next run completes whatever is missing.
* Each file is readable only by the one account that needs it: the PostgreSQL owner password by the
  database server (uid 999), the API secrets by the API (uid 10001). The API never receives the owner
  password, exactly as before.
* NEXGUARD_ENV=production: nothing is generated. Every required secret must come from .env (or be
  provided as a file by the operator); a missing one stops the stack with a clear message.
* Secret VALUES are never printed. The first administrator's generated password (development only,
  when ADMIN_EMAIL is not configured) is shown by `docker compose exec backend cat <path>`.

Run:  python bootstrap_secrets.py [--dir /run/nexguard-secrets]
"""
from __future__ import annotations

import argparse
import base64
import os
import secrets
import sys
from dataclasses import dataclass

SECRETS_DIR = "/run/nexguard-secrets"
POSTGRES_UID = 999          # "postgres" user of the official postgres image
API_UID = 10001             # "nexguard" user of the backend image (Dockerfile)
DEFAULT_ADMIN_EMAIL = "admin@nexguard.local"


@dataclass(frozen=True)
class Secret:
    name: str                       # environment variable (and file name in lower case)
    owner: int                      # uid that may read the file
    generate: str                   # "token" | "ed25519_seed" | "admin_password"
    required: bool = True           # production: must be provided


SECRETS = (
    Secret("POSTGRES_PASSWORD", POSTGRES_UID, "token"),
    Secret("APP_DB_PASSWORD", API_UID, "token"),
    Secret("DATA_ENCRYPTION_KEY", API_UID, "token"),
    Secret("SIGNING_KEY", API_UID, "ed25519_seed"),
)
ADMIN_SECRET = Secret("ADMIN_PASSWORD", API_UID, "admin_password", required=False)


def new_value(kind: str) -> str:
    if kind == "ed25519_seed":                         # Ed25519 private key seed (32 bytes), base64
        return base64.b64encode(secrets.token_bytes(32)).decode()
    if kind == "admin_password":                       # meets auth.password_problem(): upper, lower, digit, 12+
        return f"Ng-{secrets.token_urlsafe(18)}-7a"
    return secrets.token_urlsafe(32)                   # 256 bits


def file_path(directory: str, name: str) -> str:
    return os.path.join(directory, name.lower())


def write_atomic(path: str, value: str, owner: int | None) -> None:
    tmp = f"{path}.tmp-{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o400)
    try:
        os.write(fd, value.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, 0o400)
    if owner is not None:
        os.chown(tmp, owner, owner)
    os.replace(tmp, path)


def run(directory: str, env: dict[str, str], chown: bool = True) -> tuple[list[str], list[str]]:
    """Returns (report lines, problems). Problems = the stack must not start."""
    production = (env.get("NEXGUARD_ENV") or "development").strip().lower() == "production"
    os.makedirs(directory, exist_ok=True)
    # Two other accounts (postgres uid 999, API uid 10001) must open their own file: traverse only, no listing;
    # every file is 0400 for its one owner.
    os.chmod(directory, 0o711)  # noqa: S103  # nosec B103
    for leftover in os.listdir(directory):          # an interrupted earlier run
        if ".tmp-" in leftover:
            os.remove(os.path.join(directory, leftover))
    report, problems = [], []
    wanted = list(SECRETS)
    if not production and not (env.get("ADMIN_EMAIL") or "").strip():
        wanted.append(ADMIN_SECRET)                 # development: a first administrator to sign in with
    elif os.path.exists(admin_file := file_path(directory, ADMIN_SECRET.name)):
        os.remove(admin_file)                       # an own ADMIN_EMAIL (or production): no generated password
        report.append("ADMIN_PASSWORD: generated development password removed (ADMIN_EMAIL / production)")
    for s in wanted:
        path = file_path(directory, s.name)
        given = (env.get(s.name) or "").strip()
        owner = s.owner if chown else None
        if given:
            write_atomic(path, given, owner)
            report.append(f"{s.name}: from .env")
        elif os.path.exists(path):
            report.append(f"{s.name}: kept (existing)")
        elif production and s.required:
            problems.append(f"{s.name} is not set (NEXGUARD_ENV=production generates nothing: set it in .env)")
        else:
            write_atomic(path, new_value(s.generate), owner)
            report.append(f"{s.name}: GENERATED (random, stored only in the nexguard_secrets volume)")
    return report, problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="One-shot secrets bootstrap for docker compose.")
    parser.add_argument("--dir", default=SECRETS_DIR)
    args = parser.parse_args(argv)
    try:
        report, problems = run(args.dir, dict(os.environ), chown=os.geteuid() == 0)
    except OSError as exc:
        print(f"bootstrap: cannot write the secrets volume ({type(exc).__name__}: {exc.strerror}).", file=sys.stderr)
        return 1
    for line in report:
        print(f"bootstrap: {line}")
    if problems:
        for p in problems:
            print(f"bootstrap: ERROR {p}", file=sys.stderr)
        return 1
    mode = (os.environ.get("NEXGUARD_ENV") or "development").strip().lower()
    print(f"bootstrap: secrets ready ({mode}). Values are never printed.")
    if os.path.exists(file_path(args.dir, ADMIN_SECRET.name)) and not (os.environ.get("ADMIN_EMAIL") or "").strip():
        print(f"bootstrap: first administrator: {DEFAULT_ADMIN_EMAIL} - its password: "
              f"docker compose exec backend cat {file_path(SECRETS_DIR, ADMIN_SECRET.name)}  "
              "(two-step sign-in is set up at the first sign-in; change the password afterwards)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
