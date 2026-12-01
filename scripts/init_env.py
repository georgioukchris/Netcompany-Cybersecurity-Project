"""Create .env from .env.example, or complete an existing .env, with strong random secrets.

Only EMPTY or MISSING secret settings are filled; an existing value is never changed (the database
volume and the stored MFA secrets depend on them). Run: make env   (or python scripts/init_env.py)
"""
import base64
import contextlib
import re
import secrets
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GENERATED = ("POSTGRES_PASSWORD", "APP_DB_PASSWORD", "DATA_ENCRYPTION_KEY", "LEDGER_SIGNING_KEY")


def new_value(name: str) -> str:
    if name == "LEDGER_SIGNING_KEY":           # Ed25519 private key seed (32 bytes), base64
        return base64.b64encode(secrets.token_bytes(32)).decode()
    return secrets.token_urlsafe(32)


def main(env_path: Path = ROOT / ".env", example: Path = ROOT / ".env.example") -> list[str]:
    created = not env_path.exists()
    if created:
        shutil.copyfile(example, env_path)
    text = env_path.read_text(encoding="utf-8")
    filled = []
    for name in GENERATED:
        value = new_value(name)
        line = re.compile(rf"^{name}=(.*)$", re.M)
        m = line.search(text)
        if m is None:
            text = text.rstrip("\n") + f"\n{name}={value}\n"
            filled.append(name)
        elif not m.group(1).strip():
            text = text[:m.start()] + f"{name}={value}" + text[m.end():]
            filled.append(name)
    env_path.write_text(text, encoding="utf-8")
    with contextlib.suppress(OSError):         # e.g. a file system without POSIX modes
        env_path.chmod(0o600)
    print(("Created .env" if created else "Updated .env") +
          (f": generated {', '.join(filled)}" if filled else ": nothing to generate"))
    if "ADMIN_EMAIL=\n" in text or re.search(r"^ADMIN_PASSWORD=\s*$", text, re.M):
        print("Next: set ADMIN_EMAIL and ADMIN_PASSWORD (the first administrator) in .env")
    return filled


if __name__ == "__main__":
    sys.exit(0 if main() is not None else 1)
