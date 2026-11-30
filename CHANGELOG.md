# Changelog

## Unreleased — repository structure (no functional change)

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
