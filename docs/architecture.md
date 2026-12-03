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
│   │   ├── settings.py       environment settings read once (DEBUG, UNAPPROVED_AI_MODE)
│   │   ├── routes_scan.py    /health, /api/providers, /api/policy, /api/scan, /api/chat
│   │   ├── routes_shadow.py  /api/shadow/* (extension: events, prompt & file scanning, policy preview)
│   │   ├── routes_extension.py  /api/extension/{enroll,rotate,policy}, /api/admin/installs/*
│   │   ├── routes_admin.py   /api/admin/{incidents,policy,intelligence,security-audit,shadow/*}
│   │   ├── routes_auth.py    /api/auth/* (login, logout, me, reset)
│   │   ├── routes_users.py   /api/admin/users/*
│   │   ├── routes_honeytokens.py  /api/admin/honeytokens/*
│   │   ├── routes_redirect.py     /api/shadow/handoff, /api/handoff/redeem, /api/admin/safe-redirect
│   │   ├── routes_account.py      /api/auth/mfa*, /api/auth/password (own account), /api/admin/users/{id}/mfa-reset
│   │   ├── routes_alerts.py       /api/admin/alerts (channel status, test alert)
│   │   ├── incident_filters.py    validation of the incident-queue filters (list + CSV)
│   │   ├── routes_public.py       /api/public/config, /.well-known/security.txt
│   │   ├── routes_downloads.py  /api/extension/info, /downloads/ai-shield-*.zip
│   │   └── compliance/       /api/v1/compliance/*: common.py (session, MFA, tenant, permission) + one module
│   │                         per area (organisation, requirements, registers, evidence, work, reports, members)
│   ├── dlp/                  DLP engine, no HTTP: datatypes.py (type catalogue), scanner.py (runs normalise.py,
│   │                         detectors.py, validators.py, encodings.py, injection.py), policy.py,
│   │                         policy_versions.py, file_scan.py + pdf_extract.py (isolated worker), pseudonymizer.py,
│   │                         safe_rewrite.py, honeytokens.py, handoffs.py (Safe Redirect), intelligence.py
│   ├── identity/             auth.py (users, sessions), mfa.py, access.py (who may scan), credentials.py +
│   │                         installs.py (per-install extension credentials), signing.py (Ed25519 verdicts)
│   ├── observability/        ledger.py (hash-chained audit), security_log.py + event_catalog.py, alerts.py, metrics.py
│   ├── core/                 database.py (pool, migrations), state.py, limits.py, crypto_box.py (encryption at rest),
│   │                         runtime_secrets.py, config_check.py (start-up refusal), retention.py (daily purge)
│   ├── compliance/           Compliance Center engine (docs/compliance.md)
│   ├── ai/                   AI provider gateway for the Secure AI Chat
│   ├── version.py, manage_users.py (CLI), bootstrap_secrets.py (compose bootstrap), extension_build.py
│   └── tests/                pytest: security/ (audit regression suite), regression/ (detection, policy,
│                             PDF, intelligence cases), integration/ (real PostgreSQL), e2e/ (real browser)
├── browser-extension/
│   ├── src/                  the extension: one manifest.json, loads as-is in Chrome and Firefox
│   └── tests/                node --test
├── config/providers.json     single list of guarded AI services
├── VERSION                   release version (scripts/set_version.py copies it everywhere)
├── scripts/                  set_version.py, init_env.py (make env), package_extension.py, test_report.py
├── database/migrations/     versioned schema migrations (migrate.sh applies them, with checksums)
├── database/app_role.sql     the API's rows-only database role (run by the `migrate` service)
├── deploy/Caddyfile          optional HTTPS front (docker compose --profile https)
├── frontend/                 static pages, ES modules, no build step
│   ├── shared/               served at /assets/ (the only copy of each asset)
│   │   ├── app.js            module: $, esc, dates, NG.api / session / toast / confirmDialog / every, re-exports i18n
│   │   ├── i18n.js           module: initI18n, t, tn, translate (texts from i18n/<lang>.json)
│   │   ├── i18n/el.json      every visible text of every page
│   │   ├── theme.css         dashboards: design tokens, top bar, buttons, tags, panel headings
│   │   ├── ui.css            toasts, confirm dialog, category colours, i18n loading state
│   │   ├── fonts.css, nexguard.css (website + login), fonts/, img/
│   ├── technical-dashboard/  /admin/: index.html, style.css, js/main.js (entry) + one module per section
│   ├── user-dashboard/       /app/: index.html, style.css, app.js (entry)
│   ├── compliance-center/    /compliance/: index.html, style.css, app.js
│   ├── login/, website/      /login/, /  (login.js, site.js entries)
├── docs/                     architecture, extension guide, compliance, security reports
├── Dockerfile, docker-compose.yml, Makefile
└── .github/workflows/security.yml   CI: gitleaks, pip-audit, bandit, pytest, node tests, docker build + trivy
```

Only `api/` and `main.py` import FastAPI; `dlp/` uses nothing but `core/` and `observability/`; nothing below
the HTTP layer imports it (`tests/security/test_architecture.py` enforces all three). Where new code goes: a
detector or data type → `dlp/`; anything about who is calling → `identity/`; an audit / event / alert →
`observability/`; shared infrastructure → `core/`; an endpoint → `api/` (one router module per area). Routers never call the scanner directly: they go through `api/services.py`, which
enforces the size cap, the concurrency gate and the audit record (NO SCAN — NO SEND).

## Guard rails that catch mistakes

| Test | Fails when |
|---|---|
| `tests/security/test_architecture.py` | a package imports in the wrong direction (e.g. FastAPI outside `api/`, `dlp/` reaching into `identity/`) or a module is left loose in `backend/` |
| `tests/security/test_api_surface.py` + `api_surface.json` | a route is added, removed or loses its auth dependency; middleware order or static mounts change |
| `tests/security/test_http_smoke.py` (CI, real FastAPI) | unauthenticated calls stop returning 401, host check / security headers / login redirect break |
| `tests/security/test_provider_registry.py` | backend, the migrations, manifests, `prompt-guard.js` or the extension settings page disagree with `config/providers.json` |
| `tests/integration/test_database.py` (CI, real PostgreSQL) | the pool, transactions, session / install "last seen" throttling, incident storage or the retention purge break against a real database |
| `tests/regression/` | a detection, pseudonymisation, policy-matrix, PDF or intelligence case changes behaviour |
| `tests/e2e/test_prompt_guard.py` (CI, real browser) | the extension's content script stops holding Enter / click / submit / files, sends on BLOCK or failure, leaks a value on REDACT, or skips WARN / Safe Redirect |
| `tests/security/test_mfa.py`, `test_alerts.py`, `test_incident_queue.py`, `test_gateway.py` | the sign-in second step, alert content / limits, queue filters / CSV safety, AI timeout / concurrency regress |
| `tests/security/test_runtime_hardening.py` | the file worker would parse without memory/CPU limits, or "last seen" writes stop being throttled |
| `tests/security/test_version.py` | backend or a manifest carries a different version than `VERSION` |
| `tests/security/test_schemas.py` | provider / team validation drifts, or a removed field starts breaking old extensions |
| `tests/security/test_extension_static.py` | the Chrome and Firefox builds drift apart, or unsafe extension patterns appear |
| `tests/regression/test_type_catalog.py` + `type_vectors.py` | a data type is added without label, policy row, vectors, or a floor is weakened |
| `tests/regression/test_evasion_fuzz.py` + `data/evasion_baseline.json` | the detection rate of any (type, evasion) pair drops below its recorded baseline |
| `tests/security/test_decision_pipeline.py` | a stage is dropped or reordered, or the decision receipt changes shape |
| `tests/security/test_signing.py` | a verdict / policy signature stops verifying in Python **and** in Node (the extension's WebCrypto code) |
| `tests/integration/test_ledger_db.py`, `test_state_db.py`, `test_policy_versions_db.py` | the audit chain, the shared state store / outbox or the policy life-cycle break against PostgreSQL |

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
   (`api/schemas.py` `SUPPORTED_AI_PROVIDERS`, the three lists and the catalog rows in a new migration,
   `manifest.json` and `prompt-guard.js` in **both** extension builds).
3. Check the site's composer with the extension (selectors in `prompt-guard.js`).

This is about the AI *websites* the extension guards. The Secure AI Chat's own model providers are a separate
list: `SUPPORTED_PROVIDERS` in `backend/ai/gateway.py` (currently Google Gemini only), served by `GET /api/providers`
and used as is by the User Dashboard's provider/model selectors. A new chat provider needs its client in `ai/`
and an entry there; the dashboard needs no change.

## Database accounts and migrations

Versioned migrations: `database/migrations/NNNN_lower_snake.sql`, applied in order, each once and in its own
transaction, recorded in `schema_migrations` with the SHA-256 of the file. `0001_baseline.sql` is the former
`init.sql` (idempotent, so a database created by an older release is adopted as is). Never edit an applied
migration: the run stops when a recorded checksum differs. A schema change = a new file.

Docker: the one-shot `migrate` service (database owner) runs `database/migrate.sh` and `database/app_role.sql`;
the API connects as `APP_DB_USER` with `DB_MIGRATE=false`, so it only checks that the recorded version equals
this release's newest migration and never runs DDL. The app role can SELECT / INSERT / UPDATE / DELETE rows of the
current and future tables (default privileges) and nothing else (`schema_migrations` is read-only for it). Without
Docker a single account with `DB_MIGRATE=true` (default) applies the pending migrations at start-up
(`database.migrate()`, same table and checksums as `migrate.sh`).

## Database access

Always `with get_connection() as conn:` (from `core/database.py`): a pooled connection that commits on success and
rolls back on error. Pool size and wait time come from `DB_POOL_*` (see `.env.example`). Add a test under
`tests/integration/` for new SQL; CI runs it against a real PostgreSQL. Frequently refreshed timestamps follow
the `LAST_SEEN_RESOLUTION_S` pattern (write only when stale) instead of an UPDATE per request.

## Data retention and backups

`core/retention.py` deletes records older than `DATA_RETENTION_DAYS` (default 365; `0` keeps everything; below 30 the
server refuses to start): incidents (their `incident_activity` rows follow by `ON DELETE CASCADE`),
`shadow_ai_events`, `honeytoken_hits`, `safe_handoffs`, `account_activity`, `security_policy_audit`. It runs as a
background task started in `main.py`'s lifespan: once at start-up, then every 24 hours; a failure is logged and
retried at the next run. Each purge is a fixed, parameterised `DELETE`. A new event table gets a line in
`retention.PURGES` and in the integration test. Configuration tables (users, installs, honeytokens, the AI
inventory) are never purged.

Backups: `make backup` (`pg_dump -Fc` inside the `db` container into `backups/`, git-ignored, mode 600) and
`make restore FILE=… CONFIRM=yes` (`pg_restore --clean --single-transaction`, then the backend restarts).

## Extension points

| To add | Where | Picked up by |
|---|---|---|
| A chat AI provider | adapter module in `ai/` + entry in `ai/gateway.PROVIDERS` | `/api/providers`, the chat's selectors |
| An alert channel | class with `name`, `configured()`, `send(alert)` in `alerts.CHANNELS` | sending, the Admin Console status strip (label `admin.alerts.channel.<name>`) |
| An alert event | key in `alerts.EVENTS` + one `alerts.notify(...)` where it happens | `ALERT_EVENTS`, the status strip |
| An incident-queue filter | parser line in `api/incident_filters.parse_filters` + one clause in `database._SEARCH_SQL` | queue and CSV |
| A table to purge | one line in `retention.PURGES` | the daily purge |
| A secret stored in the database | `crypto_box.encrypt(value, "<table>:<id>")` / `decrypt` | key rotation via `DATA_ENCRYPTION_KEY_OLD` |
| A block in the account card | a `mount…` function in `frontend/shared/account-panel.js` | Admin Console and User Dashboard |
| A required secret | `config_check.ALWAYS_REQUIRED` + `scripts/init_env.py` `GENERATED` + `bootstrap_secrets.SECRETS` (owner uid) + `runtime_secrets.FILE_BACKED` + its `NAME_FILE` in `docker-compose.yml` | start-up check, `make env`, `docker compose up` |
| A text encoding to look inside (like base64) | one line in `scanner.ENCODED_BLOB_DECODERS` (blob regex, decoder -> text or None) | every scan; the whole blob is flagged when it decodes to a protected value |
| An Office part to skip as layout-only | `file_scan._OOXML_LAYOUT_PART` (every other XML part is read) | DOCX / XLSX / PPTX extraction |
| A column that stores a person's e-mail | `auth.EMAIL_COLUMNS` (`tests/security/test_gdpr.py` fails until it is listed) | GDPR erasure |
| A public, non-secret setting for the website | `api/routes_public.public_config` | `frontend/website/site.js` |
| A Shadow-AI site | `config/providers.json` (see *Add an AI provider*) | extension, catalog, backend |

## Sign-in, MFA and alerts

`identity/mfa.py`: TOTP (RFC 6238, SHA-1, 6 digits, 30 s, ±1 step) with the standard library; a code is accepted once
(`last_step`); the secret is stored AES-GCM-encrypted (`core/crypto_box.py`, bound to the user id); 8 recovery codes
stored as SHA-256. Sessions record `mfa_at`; `auth.session_user` ends admin sessions without it (when required)
or idle longer than `ADMIN_IDLE_MINUTES`. `/api/auth/login` answers `{mfa: "verify" | "setup", mfa_token}`
instead of a session when a second step is needed; `/api/auth/mfa` finishes the sign-in. The pending sign-in lives in
the state store (5 minutes, 5 attempts; see *State store*), so any worker can finish it. Wrong
codes count on the same per-account / per-IP throttle as wrong passwords.

`observability/alerts.py`: `notify()` is called from `api/services.policy_check` and never blocks or raises; it puts the alert in
the state store's outbox (`alerts.enqueue`), which delivers it with retries — durably when `STATE_BACKEND=postgres`; webhook redirects are not followed and only https (or http to localhost) is accepted at start-up.

## Front-end

**Modules.** Each page has exactly one `<script type="module">`; it imports what it needs
(`import { $, NG, t } from "/assets/app.js"`). Nothing is shared through globals.
`NG.api(path, { json })` (session cookie, 401 → login, error details), `NG.toast`, `NG.confirmDialog`,
`NG.every(seconds, fn)` (polling only while the tab is visible).

**Admin Console sections.** `technical-dashboard/js/main.js` has a list `SECTIONS`. A section is a module that
exports `{ id, init(), load() }`: `id` is its `<section id>` (tab highlighting), `init` wires its buttons once,
`load` (re)loads its data (the hero "Ανανέωση" reloads every section). Shared data is in `state` (`core.js`).
New section = new `js/<name>.js` + one line in `SECTIONS` + its `<section>` in `index.html`.

**Texts (i18n).** Every visible text is in `shared/i18n/el.json`.
- HTML: `<h3 data-i18n="admin.users.2"></h3>`; a text that wraps child elements uses `{0}`, `{1}`… and the same
  child nodes are put back (ids and JS references survive); attributes: `data-i18n-attr="placeholder:key;…"`.
- JS: `t("admin.case.resolved", { id })`, plurals `tn("admin.incidents.new", n)` (`_one` / `_other` keys).
- Texts are always inserted as text, never HTML. Server texts (API error details, policy rows, recommendations)
  come from the backend as they are.
- New language: copy `el.json` to `<lang>.json` and translate the values; it is chosen by `<html lang>` or
  `localStorage["ng.lang"]`. `test_i18n.py` checks keys, placeholders and that no text is left in HTML or JS.

**Styles.** Dashboards load `/assets/theme.css` (tokens, top bar, buttons, tags, panel headings) before their own
`style.css`, which keeps only page layout and the few values that differ. The CSP has no `'unsafe-inline'`: no
`<script>`/`<style>` blocks, no `style=` or `on*=` attributes, not even in JS template strings; colours are classes
(`.c-PERSONAL` … in `ui.css`), computed sizes go through the CSSOM.

**Tests.** `test_frontend_static.py` (one module entry per page, no duplicated assets, image sizes, `?v=` = `VERSION`,
no inline styles/scripts, no `alert`/`confirm`), `test_i18n.py` (catalog rules above), and
`tests/e2e/test_frontend_browser.py`: the four pages in headless Chromium with the production CSP and synthetic API
answers, including a made-up second language; any JavaScript error, CSP violation or missing key fails it.

## Release a new version

`VERSION` (repo root) is the only place the version is decided. `make version VERSION=2.3.0` writes it
to `backend/version.py` (shown by `/health` and the API docs) and to the extension manifest (`browser-extension/src/manifest.json`), and turns
the `## Unreleased` heading of `CHANGELOG.md` into the release heading. `test_version.py` fails if any
copy disagrees. It also updates the `?v=` cache keys of the front-end. Always bump before shipping an extension change: browsers only update to a higher version,
and the backend caches the download zip per version.

## Remove a request field

Delete it from the model. Pydantic ignores unknown fields, so old clients that still send it keep
working; add a case to `test_schemas.py::test_removed_fields_from_old_extensions_are_ignored`.

## Honeytokens (leak tracing)

`dlp/honeytokens.py`. An admin creates a decoy value (ΑΦΜ, IBAN, card, email, API key) for a named document; it is
generated to pass the scanner's own validators, shown once, and stored only as an HMAC-SHA256 digest (key in
`app_secrets`) plus a short hint. `services.policy_check` looks the scanner's entity spans up in the cached
digest set (evasions included, since the spans already see through them): a hit adds a `PROTECTED_DOCUMENT`
finding (BLOCK, no "safe version") and a `honeytoken_hits` row linked to the incident. Users only ever see
"δεδομένα από προστατευμένο εταιρικό έγγραφο". The policy preview does not check honeytokens, so probing a value
always leaves an incident. New value type: a generator in `GENERATORS`, its canonical form in `CANONICAL`, and the
type in the `honeytokens.token_type` CHECK (a new migration).

## Safe Redirect (Shadow AI → company AI)

`dlp/handoffs.py` + `api/routes_redirect.py`. For a provider whose inventory status is UNAPPROVED, `/api/shadow/scan-prompt`
(and `/api/shadow/scan-file` for attached files) returns `redirect` and the extension offers "continue in the company Secure AI Chat". Accepting creates a handoff:
the prompt (or a file's extracted text, via `scan-file` with `handoff: true`) is kept in process memory only (2 minutes, single use) and the browser opens `/app/#handoff=<token>`;
the dashboard removes the token from the address bar, redeems it and puts the prompt in the input box (never sent
automatically). The database keeps metadata only, for `/api/admin/safe-redirect`. `UNAPPROVED_AI_MODE`
(`offer` / `require` / `off`) decides whether the user may also stay; `require` is enforced by the server
(`UNAPPROVED_AI_TOOL` → BLOCK, for files too). Several backend processes would need a shared store (e.g. Redis).

## Add a detector

1. Declare the type once in `dlp/datatypes.py` (label, default action, category, policy row, token prefix, and a
   `floor` if no policy may ever be weaker than it). `dlp/policy.py`, `dlp/intelligence.py` and the scanner's
   placeholders read it from there; `_check()` refuses an inconsistent catalogue at import.
2. Add the pattern to `dlp/detectors.py` (`DETECTORS`), a checksum to `dlp/validators.py` if the format has one, a new
   encoding to `dlp/encodings.py`, a prompt-injection signal to `dlp/injection.py` with cases in
   `tests/regression/data/injection_cases.json` (linear-time regexes only: there are ReDoS performance tests).
   If values of this type may be broken over two lines and the type has a checksum or a self-evident shape,
   add it to `scanner.JOIN_ACROSS_LINES`.
3. Add FOUND / NOT_FOUND vectors in `tests/regression/type_vectors.py` (`test_type_catalog.py` fails until
   they exist), then record its evasion rates: `UPDATE_EVASION_BASELINE=1 pytest tests/regression/test_evasion_fuzz.py`.

## Decision pipeline

`api/services.decide()` runs three ordered lists of stages over one `Decision` object:
`SIGNALS` (scanner, extension vault, honeytokens, unapproved AI tool) → `DECIDE` (policy of the caller's team,
picture rule) → `EFFECTS` (safe rewrite, redaction, incident, honeytoken hits, alerts, log). A stage is a function
`(Decision) -> None`; adding one is one function and one list entry. Every stage writes a line to the decision
*receipt*, stored with the incident (`incidents.decision`, `incidents.policy_version`), so an analyst sees why a
request was blocked and under which policy version.

## Policy versions

`dlp/policy_versions.py` + `/api/admin/policy/versions…`: rules are data (table `policy_versions`), life-cycle
draft → canary (listed teams) → active → retired, per-team overrides, `simulate` (replays the data types and teams of recent incidents under the
draft — no text is stored or re-scanned — and counts which decisions would become stricter or looser), `rollback` to the previous active. Floors from `dlp/datatypes.py` are enforced on every
save, so no version can allow a credential or a card. Every change is written to the audit ledger.
`effective(team)` is cached for 10 s per worker.

## State store

`core/state.py`: one interface (`StateStore`) for short-lived shared state — MFA challenges, AI hand-offs (prompt
encrypted with `crypto_box`), rate-limit counters, alert dedup — and an outbox for work that must survive a crash
(alerts). `STATE_BACKEND=memory` (one process) or `postgres` (UNLOGGED tables `state_kv` / `state_hits`, outbox with
`FOR UPDATE SKIP LOCKED`, so several workers can share it). `WEB_CONCURRENCY>1` requires `postgres` (start-up check).
New shared state: `state.get_store().put / get / take / hits`; new background work: `state.on("<topic>", handler)` and
`get_store().enqueue("<topic>", payload)`.

## Audit ledger

`observability/ledger.py` (migration `0003`): an append-only hash chain of accountable actions (accounts, installs, security
policy, policy versions, incident transitions), written in the same transaction as the change. People are HMAC
pseudonyms, never e-mails, so GDPR erasure needs no rewrite. Checkpoints every `LEDGER_CHECKPOINT_EVERY` entries
are signed with `SIGNING_KEY` and copied to the security log (SIEM). `python -m ledger verify` finds the first
broken entry; `python -m ledger checkpoint` writes one now. Before changing `SIGNING_KEY`, note its public key
(`python -m ledger pubkey`) and list it in `SIGNING_PUBLIC_KEYS_OLD`, or earlier checkpoints stop verifying.
Checkpoints written while no key was set are hash-checked and counted as `unsigned_checkpoints`. The app role cannot UPDATE / DELETE / TRUNCATE these tables.

## Signed verdicts and policy

With `SIGNING_KEY` (Ed25519, `make env` creates it) the server signs every scan verdict
(`install_uid`, request `nonce`, SHA-256 of the scanned text, action, policy version, 60 s expiry) and the policy it
gives to extensions (with an increasing `policy_seq`). The extension pins the public key at enrolment (or from the
build), verifies with WebCrypto and **fails closed**: a missing, wrong, expired or replayed verdict releases nothing,
and an older policy is refused. A proxy or a tampered server answer cannot turn BLOCK into ALLOW. Needs
Chrome 137+ / Firefox 129+ (Ed25519 in WebCrypto); extensions enrolled before the key existed must enrol again.

## Metrics and security events

`GET /metrics` (Prometheus text, `Authorization: Bearer <METRICS_TOKEN>`; 404 when unset): decisions per action,
findings per type, security events per name, scan latency, outbox backlog, pool usage — counts only, never values.
`observability/event_catalog.py` lists every security-log event with its ECS fields (`event.category`, `event.type`,
`event.outcome`); `security_log.event()` adds them, so a SIEM needs no per-event parsing. A new event = one entry
there (a test fails for an event that is logged but not catalogued).

## Start-up and secrets (Docker)

```
docker compose up --build
  bootstrap (one-shot, root + CHOWN only, no network)  -> nexguard_secrets volume: one 0400 file per secret
  db        (waits for bootstrap; internal network)    <- POSTGRES_PASSWORD_FILE (uid 999 only)
  migrate   (waits for db healthy)                     <- owner + app passwords; migrate.sh + app_role.sql
  backend   (waits for migrate; uid 10001)             <- APP_DB_PASSWORD_FILE, DATA_ENCRYPTION_KEY_FILE, SIGNING_KEY_FILE
```

Compose interpolates `${VARS}` before any container starts, so secrets cannot be generated as environment variables;
they are files, and `runtime_secrets.apply()` (first import of `main.py`, also in `core/database.py`) turns `NAME_FILE`
into `NAME` and builds `DATABASE_URL` from `DB_HOST` + the app password. A variable set explicitly (from `.env`) always
wins, and `bootstrap` copies it into the volume, so both paths agree. `NEXGUARD_ENV=production` makes `bootstrap`
generate nothing and `config_check.production_problems()` require the public settings.

## Names: NexGuard and "AI Shield"

The product is **NexGuard**. Its earlier working name, *AI Shield*, remains only where changing it would break
existing installations, so it is kept on purpose:

| Where | Name | Why it stays |
|---|---|---|
| Environment variables of the tests and some settings | `AI_SHIELD_*` | existing `.env` files and CI configuration |
| PostgreSQL database and owner account | `ai_shield` | existing database volumes |
| Firefox add-on id | `ai-shield-shadow-radar@local.demo` | a new id would be a different add-on: installed copies would stop receiving updates |
| Download file names, extension message types | `ai-shield-*.zip`, `AI_SHIELD_*` | links and installed extensions in the field |

New code and documentation use NexGuard.

