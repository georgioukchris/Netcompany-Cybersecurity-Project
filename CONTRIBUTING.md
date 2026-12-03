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
- The extension has one source tree, `browser-extension/src/`, with one `manifest.json` that loads directly in
  Chrome and Firefox. Store packages drop the other browser's keys (`FOREIGN_KEYS` in
  `backend/extension_build.py`). New guarded site: add it to `config/providers.json`, then to `manifest.json`
  (`host_permissions` + `content_scripts`); the provider-registry test names anything left out.
- Tests: a list of cases is one table-driven test (`security.helpers.each`), not one test per row; prefer
  realistic inputs (a real-looking prompt or document) over bare values.
- Dependencies: edit `backend/requirements.in`, run the `lock` workflow and commit the regenerated
  `backend/requirements.txt` (exact versions + hashes; Docker and CI install it with `--require-hashes`).
- Every new endpoint is listed in `backend/tests/security/api_surface.json` with its auth dependency.
- CI (`.github/workflows/security.yml`) must be green before merging: pre-commit hooks (incl. ruff with the
  rules in `ruff.toml`), pyright, ESLint, actionlint, hadolint, gitleaks, pip-audit, bandit, pytest (with
  PostgreSQL, real browser and a coverage floor), node tests, docker build + trivy.
  Do not loosen a check to make it pass.
- A test that needs the database or the HTTP API asks for the `real_database` / `api` fixtures
  (`backend/tests/integration/conftest.py`); it needs no set-up of its own.
- Database errors are answered centrally (`main.py`: 503); routes do not wrap queries in try/except.
- Schema changes are a new numbered file in `database/migrations/` (`NNNN_lower_snake.sql`; never edit an
  applied one, its checksum is recorded); the API runs with a rows-only role,
  so it never applies them itself (see `docs/architecture.md` → *Database accounts and migrations*).
- A column that stores a person's e-mail goes into `auth.EMAIL_COLUMNS` (GDPR erasure; a test checks it).
- Optional local hooks: `pip install pre-commit && pre-commit install`.

## Reporting a vulnerability

See [`SECURITY.md`](SECURITY.md).
