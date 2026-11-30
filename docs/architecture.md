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
├── database/init.sql         schema + catalog seed (idempotent, also used for upgrades)
├── frontend/                 static pages: website, login, user-dashboard, technical-dashboard, shared assets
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
| `tests/security/test_extension_static.py` | the Chrome and Firefox builds drift apart, or unsafe extension patterns appear |

## Add an API endpoint

1. Put the request model in `api/schemas.py` (or next to the router if only it uses it).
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

## Add a detector

1. Add the pattern / validator to `scanner.py` (linear-time regexes only: there are ReDoS performance tests).
2. Give the finding type a category and rule in `policy.py` (`POLICY_TABLE`).
3. Add positive, negative and evasion tests under `tests/security/`.
