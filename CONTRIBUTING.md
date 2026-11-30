# Contributing

## Setup

```bash
make env        # creates .env from .env.example: set strong secrets
make up         # docker compose up -d --build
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
- CI (`.github/workflows/security.yml`) must be green before merging: gitleaks, pip-audit, bandit,
  pytest, node tests, docker build + trivy. Do not loosen a check to make it pass.

## Reporting a vulnerability

See [`SECURITY.md`](SECURITY.md).
