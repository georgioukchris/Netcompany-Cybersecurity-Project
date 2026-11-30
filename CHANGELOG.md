# Changelog

## Unreleased — robustness

- Database: connection pool (`psycopg-pool`) instead of a new PostgreSQL connection per query;
  size / timeout via `DB_POOL_*`. Pool timeouts are handled like "database unavailable" (503).
- Sessions and extension installs write "last seen" at most once per `LAST_SEEN_RESOLUTION_S`
  (default 60 s) instead of on every request.
- File inspection worker: if its memory/CPU limits cannot be applied, files are blocked
  (`no_isolation`) and the reason is logged, instead of being parsed without limits.
  `FILE_SCAN_ALLOW_UNLIMITED=true` exists for development only.
- CI: PostgreSQL service + integration tests (`backend/tests/integration`).
- Scanner: a bare 16-digit card number wrapped in base64 (24 chars) was missed; base64 blobs are
  now decoded from 20 characters (found while preparing live-test prompts).
- Cleanup: unused `X-Admin-Token` parameters on admin endpoints (auth unchanged, still in
  `require_admin`), narrower exception handling in `auth.py`, unused OAuth constant.

## 2.2.0 — 2026-11-30 — consistency fixes

- One release version: `VERSION` file; `make version VERSION=x.y.z` updates the backend and both
  extension manifests (test fails if they disagree). `/health` reports it.
- Provider validation in one place (`ProviderKey` type): the error lists every supported provider,
  in Greek, for prompt and file scans alike. Team labels use one `TeamLabel` type.
- Removed request fields that were already ignored: `team_label` (prompt / file scan) and
  `install_id`, `team_label` (Shadow AI events). Old extensions that still send them keep working.
- Removed leftovers of Google sign-in: the users list no longer reports a Google method, an account
  without a password shows as *invited*, `manage_users.py` has no `--google-only`.
  The `google_sub` column stays (unused) so existing databases upgrade without data loss.

Repository structure (no functional change):

- Project moved from `NexGuard/AI-Shield-Firefox-Local-Security-Update-v1.2/AI-Shield/` to the repository root.
- `backend/main.py` split into `backend/api/` (schemas, dependencies, scan service, one router per area);
  `main.py` now only wires the app. Endpoint code moved unchanged.
- New guard-rail tests: API surface snapshot (routes + auth dependencies, middleware order, mounts),
  HTTP smoke tests through real FastAPI (CI), AI-provider registry consistency (`config/providers.json`).
- Security reports moved to `docs/security/`; extension guide to `docs/browser-extension.md`;
  new `docs/architecture.md`, `CONTRIBUTING.md`, `Makefile`, `.editorconfig`, `.pre-commit-config.yaml`, PR template.

## 2.1.1

- Fixes from the post-merge review; CI green (gitleaks, pip-audit, bandit, pytest, node, docker + trivy).
- Dependencies: pillow >= 13.0.0; Docker image applies Debian security updates.

## 2.1.0

- Smart BLOCK: a blocked prompt comes back with a re-scanned safe rewrite (`[REMOVED_<TYPE>]`), never sent automatically.

## 2.0.0 — security hardening

- See `docs/security/SECURITY_REPORT.md` and `docs/security/REMEDIATION_PLAN.md`.
