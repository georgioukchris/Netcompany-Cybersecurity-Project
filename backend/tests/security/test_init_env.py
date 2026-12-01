"""scripts/init_env.py (make env): fills empty / missing secrets, never changes an existing value."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("init_env", ROOT / "scripts" / "init_env.py")
init_env = importlib.util.module_from_spec(spec)
spec.loader.exec_module(init_env)


def test_new_env_gets_strong_distinct_secrets(tmp_path):
    env = tmp_path / ".env"
    assert init_env.main(env, ROOT / ".env.example") == list(init_env.GENERATED)
    values = dict(line.split("=", 1) for line in env.read_text().splitlines() if "=" in line and not line.startswith("#"))
    secrets_ = [values[k] for k in init_env.GENERATED]
    assert len(set(secrets_)) == len(init_env.GENERATED) and all(len(v) >= 40 for v in secrets_)
    import base64
    assert len(base64.b64decode(values["LEDGER_SIGNING_KEY"])) == 32       # an Ed25519 seed
    assert (env.stat().st_mode & 0o077) == 0                     # owner only


def test_existing_values_are_kept_and_missing_ones_added(tmp_path):
    """Upgrade from 2.5: the owner password must stay (the volume uses it); the new ones are added.
    Expected: POSTGRES_PASSWORD unchanged; APP_DB_PASSWORD and DATA_ENCRYPTION_KEY generated; rerun changes nothing"""
    env = tmp_path / ".env"
    env.write_text("POSTGRES_PASSWORD=existing-owner-password-1234567890\nADMIN_EMAIL=a@b.gr\n")
    assert init_env.main(env, ROOT / ".env.example") == ["APP_DB_PASSWORD", "DATA_ENCRYPTION_KEY", "LEDGER_SIGNING_KEY"]
    text = env.read_text()
    assert "POSTGRES_PASSWORD=existing-owner-password-1234567890" in text
    assert init_env.main(env, ROOT / ".env.example") == [] and env.read_text() == text
