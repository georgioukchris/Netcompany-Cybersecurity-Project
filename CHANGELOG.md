# Changelog

## Unreleased — EU & Greek regulatory Compliance Center

- **Compliance Center** (`/compliance/`, `/api/v1/compliance/...`, migration `0006_compliance.sql`): one engine with
  a module and a versioned, sourced requirement catalogue per regulation — GDPR, ν. 4624/2019 (employee privacy),
  ePrivacy / ν. 3471/2006, NIS2 / ν. 5160/2024, AI Act (with the Digital Omnibus dates), CRA, optional DORA.
  Profile-based applicability with reasons and four-eyes decisions; statuses NOT_ASSESSED … VERIFIED with derived
  EXPIRED / REQUIRES_REVIEW; registers with workflows and legal deadlines; encrypted, role-masked personal fields;
  versioned hash-chained evidence anchored in the audit ledger, automatic collectors, four-eyes verification;
  remediations; multi-tenant with six roles; CSV and HTML/PDF reports with a no-certification disclaimer.
  Employee productivity scoring and automated employment decisions are rejected by design. Catalogues are drafts
  pending legal review. Docs: `docs/compliance.md`.
- **Backend packages.** The loose modules of `backend/` are grouped by responsibility: `dlp/`, `identity/`,
  `observability/`, `core/`; the compliance routes are one module per area in `api/compliance/`; the scanner is split into
  `normalise.py`, `detectors.py`, `validators.py`, `encodings.py` (same results on the whole test corpus). No behaviour
  change (same routes, same tests). `tests/security/test_architecture.py` enforces the import directions
  (FastAPI only in `api/` + `main.py`, `dlp/` only on `core/` + `observability/`).
- **Improvement round (December 2026).** A person's other incidents only under an authorised investigation
  (ν. 4624/2019); Python dependencies locked with hashes (`requirements.in` -> `requirements.txt`, `lock`
  workflow, `--require-hashes`); Compliance Center tested in a real browser on the real app and database;
  dashboards build markup only through auto-escaping `html` templates under Trusted Types, the extension
  through DOM nodes; the Prompt Guard's decisions in `guard-core.js` with node tests; the extension's 194 texts
  in `_locales` (browser i18n); realistic tests for files, state, collectors and forms; the most complex
  functions split (same results checked against the previous code); every broad `except` says why;
  operations moved from the README to `docs/operations.md`; superseded security reports removed (the audit,
  SECURITY.md and the per-run test results remain).
- **Smarter prompt-injection detection** (`dlp/injection.py`). Six fixed phrases became weighted signals with a
  threshold: one strong signal is enough (instruction override, system-prompt extraction, chat-template markers
  such as `<|im_start|>` / `[INST]`, DAN-style jailbreaks, instructions hidden in base64 / hex), weaker ones count
  together (persona switch, "without restrictions", instructions addressed to the AI inside a pasted document,
  fake role headers, HTML comments, exfiltration links, authority claims). English, Greek and greeklish, on the
  look-alike-folded views. The receipt and the scan result name the signals (`injection_signals`), never text.
  Realistic cases: `tests/regression/data/injection_cases.json` (attacks + work text that must stay clean).
- **Leaner, realistic tests.** 1,200 collected tests became about 600 with the same checks: case lists are
  table-driven (`security.helpers.each`, all failing rows reported together) instead of one test per row. New
  end-to-end corpus of realistic workplace prompts (`realistic_prompts.json`: action, finding types, values that
  must not reach the AI, exact restore); version strings in tests follow the current release.
- **Clean-up of leftovers.** Removed: the undocumented `DEMO_USER_*` start-up account (the old demo user;
  only `ADMIN_*` creates an account now), `make extension` / `package_extension.py --unpacked` (the source
  folder loads directly), unused constants (`POLICY_VERSION`, `ACTION_RANK`, `MAX_PENDING`, `SEP`), test-only
  hooks in production code (`handoffs.pending_count`, `honeytokens._find_real`) and an unused CSS selector.
  New test: every i18n catalogue entry must be used.
- **Extension: one `manifest.json`.** `browser-extension/src/` now loads directly in Chrome (*Load unpacked*) and
  Firefox (*Load Temporary Add-on* → `manifest.json`); `browser-extension/manifests/` is gone. Store packages drop the
  other browser's keys (`FOREIGN_KEYS` in `extension_build.py`); the packaged manifests are unchanged.

## Unreleased — December 2026 security audit (docs/security/AUDIT_2026-12.md)

**Start-up: `docker compose up --build` on a fresh clone, nothing else.**
- New one-shot `bootstrap` service: missing secrets are generated (256-bit random) as `0400` files in the private
  `nexguard_secrets` volume, each owned by the only account that reads it; values in `.env` win and are copied into
  the volume, so existing installations keep their passwords. Idempotent, atomic writes, recovers from an
  interrupted run. In development a first administrator `admin@nexguard.local` gets a generated password
  (`make admin-password`); MFA is still set up at the first sign-in.
- `NEXGUARD_ENV=production`: nothing is generated (missing secrets stop the stack, by name), and the API also
  requires `SIGNING_KEY` and an https `PUBLIC_BASE_URL` and forbids `DEBUG` / unlimited file workers.
- PostgreSQL reads its password from a file and sits on an internal network (`data`): no route out, not reachable
  from the Caddy front. `migrate` explains a password that does not match an existing volume.
- The API reads `NAME_FILE` secrets and builds `DATABASE_URL` from its parts (`runtime_secrets.py`). It still never
  receives the owner password. A warning is logged when `SIGNING_KEY` is missing (development).
- `make backup-secrets` (encrypted copy of the secrets volume). CI job `compose-smoke`: fresh start without `.env`,
  pages / readiness, generated admin sign-in, secret separation, restart persistence, production refusal.

**DLP fixes (each with regression tests in `tests/security/test_audit_2026_12.py`):**
- HIGH — credentials and card / account numbers encoded as **hex**, **URL percent-encoding** or **HTML character
  references** were not detected (ALLOW). They are now decoded like base64 (`scanner.ENCODED_BLOB_DECODERS`, one
  table for all encodings) and the whole blob is flagged. The decoding bound counts only blobs that really decode,
  so padding with long words cannot push a secret past it.
- HIGH — Office files: text in parts the extractor skipped (cell comments, sheet names, custom XML, custom
  properties, charts, SmartArt, masters) was not inspected and the **original file was attached on ALLOW**. Every
  XML part except layout-only ones is now read; a package with an embedded object, ActiveX or a VBA project is
  uninspectable and blocked.
- MEDIUM — the Secure AI Chat judged the AI's answer (and the safe-rewrite check) with the built-in default rules
  instead of the policy version in force; an admin's stricter rule did not apply to answers. Fixed.
- MEDIUM — browser extension: the guard was injected at `document_idle` and listened on `document`, leaving an
  unguarded window while the page loaded and letting listeners on `window` run first. Now `document_start` and
  `window` capture listeners. Editors with `contenteditable="plaintext-only"` or a bare `contenteditable` were not
  recognised as composers (Enter was not held); every editable element is now a composer.

Docs: README (start, development vs production, upgrade, secrets volume, scaling corrected), SECURITY.md,
architecture (start-up and new extension points), browser-extension guide, `.env.example`.

## Unreleased — whole-repo static checks

Fixes found by the new checks:
- **Admin "demo seed" crashed (500).** It called `executemany` on the connection; in psycopg 3 that is a cursor
  method. Found by pyright, now covered by a PostgreSQL integration test.
- Database connections are typed as dict-row connections (pool and direct); queries that always return a row
  go through `database.one()`, which fails loudly instead of a later `None[...]`.
- **One unreadable MFA secret no longer takes the service down.** Start-up re-encryption raised on a secret no key
  could open (lost key, damaged row), so the database was never marked ready. Such a row is now skipped and
  reported (`mfa_secret_unreadable`); at sign-in its TOTP never matches (no 500) and recovery codes still work.
- `crypto_box` catches only `InvalidTag`; a damaged value is a `DecryptError`, not a stray `binascii.Error`.
- Decoy IBAN self-check no longer uses `assert` (removed under `python -O`).
- Extension routes get an `InstallClient` (install fields always set) and refuse anything else;
  `/api/auth/my-data` and the hand-off redeem answer 404/401 instead of 500 when the account/session is gone.
- Token expiry compares against the UTC date, not the server's local date.
- Tests: `assert False` inside `try` (silently passes under `-O`) replaced by `pytest.raises`; blind
  `pytest.raises(Exception)` narrowed; `zip(strict=True)`.
- Dead code removed (unused chart helper, unused content-script binding).

Accounts, installs, admin console (review of auth.py / installs.py / routes_admin.py):
- **"At least one active admin" is enforced by the database**, with the admin rows locked: two admins
  demoting each other at the same moment can no longer leave none (the route check alone could).
- **The sign-in rate limiter has bounded memory.** Checking an unknown e-mail stored an empty entry, so
  attempts with random e-mails grew it forever; now only failures are stored, expired keys are dropped
  and the total is capped.
- **A reset / invitation link is used in one transaction** (link consumed, password set, sessions ended).
- **Admin routes no longer turn every error into "database unavailable".** Database errors go through the
  one handler in main.py (503, schema upgrade when needed); a bug stays a logged 500. New routes need no
  try/except.
- One column list per table query (`USER_COLS`, `INSTALL_COLS` / `PUBLIC_INSTALL_COLS`); console answers
  never carry install secret hashes.
- `ADMIN_EMAIL` can promote an existing account when `.env` has no password for it (a weak one still
  blocks it).
- Tests: real password hashing (never faked), sign-in / lock-out / reset / invitation over HTTP, admin
  console and extension installs against PostgreSQL, the concurrent-demotion race, start-up accounts.
  Shared integration fixtures in `tests/integration/conftest.py`.
  Coverage 82% -> 88% (auth.py 55% -> 92%, installs.py 58% -> 97%, routes_admin.py 67% -> 99%); CI floor 80% -> 86%.

Checks (CI, all must pass): ruff with bug + security rules for the whole repo (`ruff.toml`), pyright on the
backend, ESLint core rules incl. no-eval for front end and extension (`eslint.config.mjs`), actionlint, hadolint.

Structural improvements (architecture review):
- **One catalogue of data types** (`datatypes.py`): label, default action, category, policy row, placeholder
  prefix and a *floor* per type, declared once; policy, intelligence and scanner read it. Credentials, cards,
  uninspectable and protected files can never be configured below BLOCK. Every type has test vectors.
- **Decision pipeline with a receipt.** `services.decide()` runs SIGNALS → DECIDE → EFFECTS stages; each stage
  adds a line to a receipt stored with the incident, together with the policy version that decided.
- **Versioned database migrations** (`database/migrations/NNNN_*.sql`, `schema_migrations` with SHA-256,
  `migrate.sh` and `database.migrate()` share them; an edited applied migration stops the run).
- **Tamper-evident audit ledger**: hash chain of every accountable action in the same transaction, people as
  keyed pseudonyms; each checkpoint is signed with Ed25519 and copied to the SIEM, append-only for the API role, `python -m ledger verify`.
- **Shared state store** (`STATE_BACKEND=memory|postgres`) for MFA sign-ins, AI hand-offs (encrypted), rate limits
  and alert dedup, plus a durable outbox for alerts: several workers are now supported.
- **Policy as data**: versioned rules, per-team overrides, what-if simulation on past incidents, canary teams,
  activation and rollback, all from the Admin Console and all in the ledger.
- **Signed verdicts and policy** (`SIGNING_KEY`, Ed25519): the extension pins the key, checks nonce, text hash
  and expiry, and fails closed; an older policy is refused. Chrome 137+ / Firefox 129+. Enrol extensions again.
- **One extension source tree** (`browser-extension/src` + a manifest per browser, one builder for downloads,
  `make extension` and packaging) instead of two copies.
- **Observability**: Prometheus `/metrics` behind `METRICS_TOKEN`; every security event carries ECS fields from
  one catalogue (`event_catalog.py`).
- **Evasion fuzzer with a ratchet** (`tests/regression/test_evasion_fuzz.py`): 6 evasion techniques × every
  type; the measured detection rate per pair is recorded and may never drop. Gaps it found and fixed:
  prompt-injection written with look-alike letters, e-mails with Cyrillic е / х (normalised to Greek and not
  folded back), and e-mail / URI / IBAN / card values split over two lines.
- Found by the full re-run against PostgreSQL: **a scan waited 10 s per request while the database was down**
  (the policy-version lookup retried the pool every time). A failed lookup is now cached for 10 s and the last
  versions read stay in force (not the defaults). **Changing `SIGNING_KEY` made every older ledger checkpoint look
  tampered**: retired public keys go in `SIGNING_PUBLIC_KEYS_OLD` (`python -m ledger pubkey`), unsigned
  checkpoints are reported, not failed.

## 2.7.0 — 2026-11-30 — fourth audit: extension in production, GDPR, hardening, coverage

Fixes:
- **The extension works with a company HTTPS server.** It used to have permission only for `localhost:8000`, so a
  real deployment was unreachable. Now: `optional_host_permissions`, asked once when a server is saved; a build
  downloaded from an HTTPS NexGuard server carries that server and its permission; `make package SERVER=…` for
  force-installed builds. Without the permission nothing is sent. Firefox 128+.
- **GDPR.** Deleting a user replaces their e-mail with an anonymous label in every table (a test checks the list of
  e-mail columns against the schema); per-user JSON export for admins and for each user (Art. 15 / 20). The analyst
  of an incident action is now stored by e-mail (it was the display name, which erasure could not find).
- **Incidents keep the reporting extension install**; the case view shows it and can revoke it.
- Backups: checksum with `openssl` (works on macOS; `sha256sum` did not).
- The read-only `ADMIN_API_TOKEN` must expire (`ADMIN_API_TOKEN_EXPIRES`, ≤ 90 days) and every use is logged.
- With SMTP, `PUBLIC_BASE_URL` is required (e-mailed links never come from the request's Host).
- `__Host-` session cookie on HTTPS; `/.well-known/security.txt` (`SECURITY_CONTACT`); a 404 page.
- The website's contact address comes from `CONTACT_EMAIL` (no placeholder address; hidden when unset).
- Correct database error message (`APP_DB_PASSWORD`, migrate service).
- Pre-commit hooks updated, run in CI and kept current by Dependabot.

Tests and docs:
- Coverage 74% → 82% (CI floor raised to 80%).
- New tests for user administration, incident actions, extension enrolment / rotation / revocation, every file
  format in-process (incl. XXE, deep JSON, zip bomb), downloads, GDPR, public endpoints, cookie, admin token.
- `scripts/test_report.py`: every CI run publishes the per-test results (`security-test-results` artifact);
  `docs/security/SECURITY_TEST_RESULTS.md` is generated from the CI run of this release. The v2.0 evidence that the
  tests catch the original vulnerabilities moved to `TEST_EVIDENCE_V2.md`; `SECURITY_REPORT.md` points to the
  current state.


## 2.6.0 — 2026-11-30 — third audit: least privilege, accounts, encryption at rest, operations

**Upgrade:** run `make env` (adds `APP_DB_PASSWORD` and `DATA_ENCRYPTION_KEY`), then `docker compose up -d --build`.
Admins sign in again.

Security:
- **Least privilege towards PostgreSQL.** New one-shot `migrate` service (owner) applies `init.sql` and creates the
  API's rows-only role (`database/app_role.sql`); the API connects with it, never sees the owner password and
  never runs DDL (`DB_MIGRATE=false`). Verified on PostgreSQL 16: DDL, `TRUNCATE`, `COPY … PROGRAM`, server file
  reads and role creation are refused; CI tests both sides.
- **Admin sessions bound to MFA**: sessions record whether the sign-in passed the second step; admin sessions
  without it (all sessions from before this version) end. Admins: 30-minute idle limit (`ADMIN_IDLE_MINUTES`) and
  no 14-day "remember me". Enabling MFA signs out the other sessions.
- **Lockout per account + IP** (5), with looser per-account (50) and per-IP (30) limits: knowing an admin's
  e-mail no longer lets anyone lock that admin out.
- **Forgot password** (e-mail link, 30 minutes, same answer for unknown e-mails, 3 per hour) and **password change**
  in the account card (current password + MFA code; other sessions end).
- **Encryption at rest** of MFA secrets (AES-256-GCM, key from `DATA_ENCRYPTION_KEY`, bound to the user, rotation
  with `DATA_ENCRYPTION_KEY_OLD`; existing secrets are encrypted at start-up).
- **Encrypted backups** (`openssl` AES-256 + PBKDF2, checksum); restore re-applies the migrations.
- Start-up refuses: weak password in `DATABASE_URL`, the owner password visible to the API, missing / weak
  `DATA_ENCRYPTION_KEY`, more than one worker process, invalid `SECURITY_LOG_SYSLOG`.

Operations:
- Optional **HTTPS** front: `docker compose --profile https` with Caddy (automatic certificates, fixed proxy address
  for `FORWARDED_ALLOW_IPS`).
- **SIEM**: `SECURITY_LOG_SYSLOG` copies every security event (same sanitised JSON) over syslog.
- Alerts are **retried** (2 s, 10 s, 30 s); a final failure becomes an `alert_failed` security event.
- `make env` creates / completes `.env` with random secrets and never changes existing values.
- Incident search indexes: GIN on findings (type filter as a jsonpath) and trigram on the source.

Supply chain and tests:
- GitHub Actions pinned to commit SHAs; `python`, `postgres` and `caddy` images pinned by digest (Dockerfile, compose
  and the CI database); trivy pinned; **Dependabot** for actions, Dockerfile, compose and pip.
- CI coverage report (74%) with a floor of 72%; contract test that keeps the browser tests' fake API equal to the real responses; tests for
  every item above (unit, PostgreSQL, browser).


## 2.5.0 — 2026-11-30 — no gaps left from the second audit

Security:
- **Two-step sign-in (MFA).** TOTP from any authenticator app, required for administrators by default
  (`ADMIN_MFA=required|optional`): an admin without it sets it up at sign-in and gets 8 single-use recovery codes
  (stored hashed). Any user can enable it from the account card; another admin can reset it (lost phone). Codes
  work once; wrong codes count on the login throttle. RFC 6238 test vectors in the tests.
- **HSTS** on HTTPS deployments.

Detection and response:
- **Real-time alerts** for honeytoken leaks and CRITICAL incidents: webhook (Teams / Slack / JSON) and/or e-mail,
  metadata only, deduplicated, capped per hour, never on the request path. Channel status + test alert in the
  Admin Console. New channels / events plug into `alerts.py`.
- **Incident queue on the server.** Filters, triage order and paging in one fixed, parameterised query, so every
  incident is reachable (it used to be the latest 500); KPIs and header counts cover all incidents. **CSV export**
  of the filtered queue (metadata only, ≤ 10,000 rows, safe against spreadsheet formulas).

Reliability:
- AI calls: per-call timeout (`AI_TIMEOUT_S`, 30 s) and a concurrency cap (`AI_MAX_CONCURRENT`, 4 → 503 "busy");
  the gateway is a provider registry; the chat's models come from `GEMINI_MODELS` / `GEMINI_MODEL`.
- `/health/ready` checks PostgreSQL; the container healthcheck uses it.
- Containers: backend memory / CPU / PID limits, log rotation for both services.
- Retention also removes extension installs revoked or expired longer than the retention period.

Extension:
- 12 real-browser tests of `prompt-guard.js` on a simulated chat page (Enter, click, submit, files, ALLOW / BLOCK /
  REDACT / WARN / Safe Redirect, every failure path sends nothing).
- `make package` builds the zips for signing / store upload; docs for permanent installation (signed Firefox
  add-on, private Chrome Web Store item, force-install policies).

Front-end: the login page's "back" links now work (they had no handler).


## 2.4.0 — 2026-11-30 — audit fixes: gaps, cleanup, docs

Gaps closed:
- **Data retention.** `DATA_RETENTION_DAYS` (default 365, `0` = keep, < 30 refused at start-up): incidents (with
  their activity log), Shadow AI events, honeytoken hits, Safe Redirect records, account activity and the policy
  audit are purged at start-up and daily (`backend/retention.py`, fixed parameterised statements).
- **Backups.** `make backup` / `make restore FILE=… CONFIRM=yes` (`pg_dump -Fc` / `pg_restore --single-transaction`);
  `backups/` is git-ignored, files are mode 600.
- **Safe Redirect for attached files.** On an UNAPPROVED service a file gets the same offer as a prompt; accepting
  moves its extracted text (never the file, at most 12,000 characters) to the Secure AI Chat through the one-time
  link (`scan-file` with `handoff: true`). The link is opened by the background worker and never reaches the page.
- **Server-driven screens.** New `GET /api/policy` (signed-in users): the User Dashboard's DLP panel now shows the
  matrix in force; the chat's provider and model selectors come from `GET /api/providers`. One `policy_rows()`
  builder serves the Admin Console, the User Dashboard and the extension.
- **Trusted proxies.** The forwarded-IP allow-list moved from the Dockerfile command to `FORWARDED_ALLOW_IPS`
  (compose, default 127.0.0.1), so a reverse proxy can be trusted without rebuilding; documented with the login
  throttle (5 failures per account, 30 per IP, per 15 minutes).

Consistency:
- User-facing name unified to **NexGuard** (extension name, titles and messages, API title, health service name,
  texts); internal identifiers (logger, database, gecko id, message types) unchanged.
- Every list of AI services now names all seven (website, login, User Dashboard, extension settings); a test checks
  that the extension settings page lists every domain of `config/providers.json`. "Attached PDF" texts now say
  "attached file" (all types are checked).
- `docs/browser-extension.md` and `README.md` rewritten for the current behaviour (no version-by-version history).

Cleanup:
- The five legacy test scripts (run as subprocesses) became normal pytest suites in `backend/tests/regression/`:
  same cases, each one reported separately (155 tests).
- Removed: the unused `oauth_states` table definition, `credentials.code_is_usable` (unused), unused CSS (old
  settings dialog, intelligence summary, Google sign-in button, divider, hints), stale `.dockerignore` entries.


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
