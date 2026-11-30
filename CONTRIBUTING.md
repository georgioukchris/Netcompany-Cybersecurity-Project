# Contributing

## Setup

```bash
make env        # creates / completes .env with random secrets; then set ADMIN_EMAIL / ADMIN_PASSWORD
make up         # docker compose up -d --build (db -> migrate -> backend)
make setup      # backend dev dependencies (for tests)
make test       # backend pytest + extension node tests
```

Layout and extension points (new endpoint, AI provider, detector): see [`docs/architecture.md`](docs/architecture.md).

## Rules

- **NO SCAN — NO SEND.** Nothing may reach an AI provider without a scan and a policy decision; anything that
  cannot be inspected is blocked.
- **No real secrets or personal data** anywhere in the repository, including tests. Use synthetic values
  (see `backend/tests/security/helpers.py`). Test fixtures are allow-listed in `.gitleaks.toml` only by path.
- Extension changes go to **both** `browser-extension/chrome` and `browser-extension/firefox`.
- Every new endpoint is listed in `backend/tests/security/api_surface.json` with its auth dependency.
- CI (`.github/workflows/security.yml`) must be green before merging: pre-commit hooks, gitleaks, pip-audit,
  bandit, pytest (with PostgreSQL, real browser and a coverage floor), node tests, docker build + trivy.
  Do not loosen a check to make it pass.
- Schema changes go to `database/init.sql` and must be idempotent; the API runs with a rows-only role,
  so it never applies them itself (see `docs/architecture.md` → *Database accounts and migrations*).
- A column that stores a person's e-mail goes into `auth.EMAIL_COLUMNS` (GDPR erasure; a test checks it).
- Optional local hooks: `pip install pre-commit && pre-commit install`.

## Reporting a vulnerability

See [`SECURITY.md`](SECURITY.md).
