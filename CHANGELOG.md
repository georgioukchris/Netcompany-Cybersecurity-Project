# Changelog

## 2.3.0 — 2026-11-30 — innovations: Honeytokens and Safe Redirect

- **Honeytokens (leak tracing).** Admins create decoy values (ΑΦΜ, IBAN, card, email, API key) for confidential
  documents: realistic, validated by the scanner, shown once, stored only as a keyed digest. Text carrying one is
  blocked (`PROTECTED_DOCUMENT`, no safe version) and the hit names the document; found through spacing, dashes
  and invisible characters. Admin Console section + leak callout in the incident view.
- **Safe Redirect.** On AI services marked UNAPPROVED the extension offers to continue in the company Secure AI
  Chat: the prompt moves through a one-time, two-minute link (memory only, never in the database or logs) and
  lands in the chat input, pseudonymised on send. `UNAPPROVED_AI_MODE=offer|require|off`; `require` is
  server-enforced. Admin Console section with visits → redirects → completed, per tool and team. The sign-in
  page keeps the link.
- Scanner: lower / mixed-case IBANs (`gr16 0110 …`) were missed; now detected when the mod-97 checksum is valid.
- Front-end: fixed the chat's `history` variable shadowing `window.history`; the extension-installs section is
  highlighted in the tabs again (section id).
- Tests: 45 unit/API tests for both features, PostgreSQL integration tests, browser tests (create honeytoken →
  value once → leak opens its incident; handoff link fills the chat once and leaves the address bar; login keeps
  the link), extension tests (handoff opens only `/app/#handoff=…`; anything else refused).


## 2.3.0 (earlier work in the same release) — robustness and front-end cleanup

Front-end structure (no visual change, verified by pixel comparison of every page):
- ES modules: one `<script type="module">` per page, explicit imports, no globals. Admin Console sections
  are modules `{ id, init, load }` listed in `js/main.js`; shared data in `state`.
- i18n: every visible text (≈640 entries) in `shared/i18n/el.json`; HTML marked with `data-i18n`, JS uses
  `t()` / `tn()`. A second language is one more JSON file (tested with a made-up catalog).
- `shared/theme.css`: design tokens, top bar, buttons, tags and panel headings shared by both dashboards.
- Fixed: the AI Shadow Radar "Ανανέωση" button had no handler.

Front-end cleanup:
- One copy of every asset in `frontend/shared` (/assets/): removed the duplicated fonts and images of the
  dashboards (~0.5 MB). Logo as WebP: 9 KB mark and 66 KB emblem instead of a 180 KB PNG.
- `?v=` cache keys all equal `VERSION` and are updated by `make version`.
- No more `alert()` / `confirm()`: in-page toasts and a confirm dialog (Cancel focused for destructive actions).
- Removed the legacy "standalone" settings (API URL, admin token, typed analyst name): the session is the
  identity, as the server already enforced.
- Shared client `/assets/app.js` (API, session, logout, toasts, confirm, polling); Admin Console split into
  `js/` files per section.
- Fixed: extension installs were not loaded on start-up (only after a manual refresh).
- New incidents appear automatically (polled every 30 s while the tab is visible) with a toast.
- Accessibility: chat status announced (`aria-live`), chart totals in the SVG label, real links instead of `href="#"`.
- Strict CSP: `style-src 'self'` (no `'unsafe-inline'`); chart colours are CSS classes.
- Tests: static front-end rules + real-browser tests (headless Chromium, production CSP) in CI.
- The chat no longer sends the ignored `user_id`.

Backend:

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
