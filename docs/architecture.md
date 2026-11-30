# Architecture and how to extend NexGuard

## Repository layout

```
.
├── backend/                  FastAPI service (Python 3.12)
│   ├── main.py               builds the app only: lifespan, error handlers, middlewares, routers, static pages
│   ├── api/                  HTTP layer
│   │   ├── schemas.py        request bodies (pydantic) + constants their validators use
│   │   ├── deps.py           auth dependencies: require_admin / require_user / require_extension / require_scan_client,
│   │   │                     CSRF origin check, rate limiting, client_ip, admin_actor
│   │   ├── services.py       the scan → policy → audit pipeline every endpoint uses (guarded_scan, policy_check)
│   │   ├── settings.py       environment settings read once (DEBUG)
│   │   ├── routes_scan.py    /health, /api/providers, /api/scan, /api/chat
│   │   ├── routes_shadow.py  /api/shadow/* (extension: events, prompt & file scanning, policy preview)
│   │   ├── routes_extension.py  /api/extension/{enroll,rotate,policy}, /api/admin/installs/*
│   │   ├── routes_admin.py   /api/admin/{incidents,policy,intelligence,security-audit,shadow/*}
│   │   ├── routes_auth.py    /api/auth/* (login, logout, me, reset)
│   │   ├── routes_users.py   /api/admin/users/*
│   │   └── routes_downloads.py  /api/extension/info, /downloads/ai-shield-*.zip
│   ├── scanner.py, policy.py, pseudonymizer.py, safe_rewrite.py, file_scan.py   DLP engine (no HTTP)
│   ├── access.py, credentials.py, installs.py, auth.py, limits.py, config_check.py, security_log.py
│   ├── database.py, intelligence.py, ai/ (AI provider gateway)
│   └── tests/                pytest (security/ = audit regression suite)
├── browser-extension/
│   ├── chrome/, firefox/     MV3 builds (same code; only manifest.json differs)
│   └── tests/                node --test
├── config/providers.json     single list of guarded AI services
├── VERSION                   release version (scripts/set_version.py copies it everywhere)
├── scripts/                  repo tooling (set_version.py)
├── database/init.sql         schema + catalog seed (idempotent, also used for upgrades)
├── frontend/                 static pages (no build step)
│   ├── shared/               served at /assets/: app.js (API client, session, toasts, confirm dialog),
│   │                         ui.css, fonts.css, nexguard.css, fonts/, img/  (the only copy of each asset)
│   ├── technical-dashboard/  /admin/: index.html, style.css, js/ (core, policy, intelligence, incidents,
│   │                         shadow, users, installs, main: one file per section, main.js last)
│   ├── user-dashboard/       /app/  (Secure AI Chat, extension download)
│   ├── login/, website/      /login/, /
├── docs/                     architecture, extension guide, security reports
├── Dockerfile, docker-compose.yml, Makefile
└── .github/workflows/security.yml   CI: gitleaks, pip-audit, bandit, pytest, node tests, docker build + trivy
```

Engine modules (`scanner`, `policy`, `file_scan`, …) never import FastAPI, so they can be tested and
reused on their own. Routers never call the scanner directly: they go through `api/services.py`, which
enforces the size cap, the concurrency gate and the audit record (NO SCAN — NO SEND).

## Guard rails that catch mistakes

| Test | Fails when |
|---|---|
| `tests/security/test_api_surface.py` + `api_surface.json` | a route is added, removed or loses its auth dependency; middleware order or static mounts change |
| `tests/security/test_http_smoke.py` (CI, real FastAPI) | unauthenticated calls stop returning 401, host check / security headers / login redirect break |
| `tests/security/test_provider_registry.py` | backend, `init.sql`, manifests or `prompt-guard.js` disagree with `config/providers.json` |
| `tests/integration/test_database.py` (CI, real PostgreSQL) | the pool, transactions, session / install "last seen" throttling or incident storage break against a real database |
| `tests/security/test_runtime_hardening.py` | the file worker would parse without memory/CPU limits, or "last seen" writes stop being throttled |
| `tests/security/test_version.py` | backend or a manifest carries a different version than `VERSION` |
| `tests/security/test_schemas.py` | provider / team validation drifts, or a removed field starts breaking old extensions |
| `tests/security/test_extension_static.py` | the Chrome and Firefox builds drift apart, or unsafe extension patterns appear |

## Add an API endpoint

1. Put the request model in `api/schemas.py`. Reuse the shared field types instead of copying
   validators: `provider_key: ProviderKey`, `team_label: TeamLabel`.
2. Add the handler to the router of its area, with the right dependency:
   `dependencies=[Depends(require_admin)]`, `Depends(require_extension)`, `Depends(require_scan_client)` or `Depends(require_user)`.
3. Any text that may reach an AI provider goes through `services.policy_check` (or `guarded_scan` for dry runs).
4. Add the route to `backend/tests/security/api_surface.json` and write a test for its auth behaviour.
5. A new area gets its own `api/routes_<area>.py` with `router = APIRouter()`, added to the router list in `main.py`.

## Add an AI provider

1. Add it to `config/providers.json`.
2. Run `make test-backend`: `test_provider_registry.py` lists every place to update
   (`api/schemas.py` `SUPPORTED_AI_PROVIDERS`, the three lists and the catalog rows in `database/init.sql`,
   `manifest.json` and `prompt-guard.js` in **both** extension builds).
3. Check the site's composer with the extension (selectors in `prompt-guard.js`).

## Database access

Always `with get_connection() as conn:` (from `database.py`): a pooled connection that commits on success and
rolls back on error. Pool size and wait time come from `DB_POOL_*` (see `.env.example`). Add a test under
`tests/integration/` for new SQL; CI runs it against a real PostgreSQL. Frequently refreshed timestamps follow
the `LAST_SEEN_RESOLUTION_S` pattern (write only when stale) instead of an UPDATE per request.

## Front-end

- Every page loads `/assets/fonts.css`; dashboards load `/assets/app.js` before their own scripts and use
  `NG.api(path, { json })` (session cookie, 401 → login, error details), `NG.toast(...)`,
  `NG.confirmDialog(...)` and `NG.every(seconds, fn)` (polling only while the tab is visible).
- The CSP has no `'unsafe-inline'`: no `<script>`/`<style>` blocks, no `style=` or `on*=` attributes, not even
  in JS template strings. Colours are classes (`.c-PERSONAL` … in `ui.css`); computed sizes go through the
  CSSOM (`el.style.width = …`).
- New Admin Console section: add `js/<section>.js` (after `core.js`, before `main.js`) and its loader to
  `loadDashboard()` in `core.js`.
- Images and fonts live only in `shared/`; `test_frontend_static.py` rejects copies, images over 100 KB,
  `?v=` keys that differ from `VERSION`, inline styles/scripts and `alert`/`confirm`.
  `tests/e2e/test_frontend_browser.py` opens the four pages in headless Chromium with the production CSP and
  synthetic API answers: any JavaScript error or CSP violation fails it.

## Release a new version

`VERSION` (repo root) is the only place the version is decided. `make version VERSION=2.3.0` writes it
to `backend/version.py` (shown by `/health` and the API docs) and to both extension manifests, and turns
the `## Unreleased` heading of `CHANGELOG.md` into the release heading. `test_version.py` fails if any
copy disagrees. It also updates the `?v=` cache keys of the front-end. Always bump before shipping an extension change: browsers only update to a higher version,
and the backend caches the download zip per version.

## Remove a request field

Delete it from the model. Pydantic ignores unknown fields, so old clients that still send it keep
working; add a case to `test_schemas.py::test_removed_fields_from_old_extensions_are_ignored`.

## Add a detector

1. Add the pattern / validator to `scanner.py` (linear-time regexes only: there are ReDoS performance tests).
2. Give the finding type a category and rule in `policy.py` (`POLICY_TABLE`).
3. Add positive, negative and evasion tests under `tests/security/`.
