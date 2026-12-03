# NexGuard — DLP for Shadow AI

NexGuard lets a company's people use AI assistants without leaking sensitive data. A browser extension
checks every prompt and every attached file **before** it leaves for ChatGPT, Gemini, Claude, Copilot,
Perplexity, DeepSeek or Mistral; a FastAPI + PostgreSQL backend decides with one DLP policy; the company's own
Secure AI Chat applies the same checks; and the Admin Console shows what was stopped, where and why.

Principle: **NO SCAN — NO SEND.** Anything that cannot be checked completely is not sent.

- Sensitive values leave only as reversible pseudonyms (`[AFM_001]`) and are restored only on the user's screen.
- Secrets and card data are blocked; a **safe rewrite** without them is offered instead of a dead end.
- **Honeytokens** reveal *which* confidential document leaked, to which AI service, from which team.
- **Safe Redirect** moves work from an unapproved AI service to the company's Secure AI Chat.
- Only metadata is stored (types, counts, provider, team, time): never prompts, files, file names or values.

Security model, threats and known limits: [`SECURITY.md`](SECURITY.md). Architecture and how to extend:
[`docs/architecture.md`](docs/architecture.md). Extension guide: [`docs/browser-extension.md`](docs/browser-extension.md).
Audit and remediation: [`docs/security/`](docs/security/).

## Repository layout

| Path | What |
|---|---|
| `backend/` | FastAPI service: `main.py` wires the app, `api/` holds the routers; `dlp/` (detection, policy, files), `identity/` (sign-in, MFA, extension installs), `observability/` (audit ledger, events, alerts), `core/` (database, limits, encryption, secrets) |
| `browser-extension/` | The extension (`src/`, one `manifest.json` for Chrome and Firefox) and its tests |
| `config/providers.json` | The single list of guarded AI services |
| `database/migrations/` | Versioned schema migrations (`migrate.sh` applies each once, with a checksum) |
| `frontend/` | Website, login, User Dashboard (`/app/`), Admin Console (`/admin/`), shared assets and the i18n catalog |
| `backend/compliance/` | Compliance Center engine: one module + versioned catalogue per regulation ([`docs/compliance.md`](docs/compliance.md)) |
| `docs/` | Architecture, extension guide, compliance, security reports |
| `scripts/` | Release helper (`set_version.py`) |

Shortcuts: `make help` lists every target. Contribution rules: [`CONTRIBUTING.md`](CONTRIBUTING.md).

## 1. Start (fresh clone)

```bash
docker compose up --build
```

That is all: no `.env`, no `make env`, no Python or PostgreSQL to install. Then open
http://localhost:8000/login/ and sign in as **`admin@nexguard.local`** with the generated password:

```bash
docker compose exec backend cat /run/nexguard-secrets/admin_password      # or: make admin-password
```

At the first sign-in the admin sets up a 6-digit code from an authenticator app (two-step sign-in is mandatory
for admins); change the password afterwards in the account card.

What happens on the first `up` (and, idempotently, on every later one):

| Service | What it does |
|---|---|
| `bootstrap` | One-shot. Creates every **missing** secret as a file in the private `nexguard_secrets` volume: `POSTGRES_PASSWORD` (database owner), `APP_DB_PASSWORD` (the API's limited account), `DATA_ENCRYPTION_KEY` (MFA secrets at rest), `SIGNING_KEY` (Ed25519) and, in development, the first admin's password. 256-bit random values; each file is `0400` and readable only by the one account that needs it (the API never sees the owner password). Values are never printed. Existing files are kept; a value in `.env` always wins. |
| `db` | PostgreSQL 16, on an internal network only (no published port). Reads the owner password from its file. |
| `migrate` | One-shot. Applies the pending `database/migrations` and (re)creates the API's least-privilege account from `database/app_role.sql`, then exits. |
| `backend` | The API + the web pages, started only after `migrate` succeeded; healthy when `/health/ready` reaches PostgreSQL. Port bound to `127.0.0.1:8000`. |

Data and secrets survive `docker compose down` / `docker compose up --build` (named volumes `postgres_data` and
`nexguard_secrets`). **Never** `docker compose down -v`: it deletes the database **and** the keys it depends on.
Back up both volumes (section 9).

Why a volume and not generated environment variables: Compose interpolates `${VARS}` before any container starts,
so no container can create variables for the others. The services therefore read their secrets from files
(`POSTGRES_PASSWORD_FILE` natively in PostgreSQL, `NAME_FILE` in the API via `backend/core/runtime_secrets.py`).

### Optional settings (`.env`)

Create `.env` only for what you want to change (`cp .env.example .env`, or `make env`, which also writes all
secrets into it). Values in `.env` take precedence over the generated files and are copied into them, so an
installation that already has a `.env` keeps its passwords and keys unchanged.

- `ADMIN_EMAIL` / `ADMIN_PASSWORD`: your own first administrator instead of `admin@nexguard.local` (12+ characters
  with upper case, lower case and a digit; common passwords are rejected). With `ADMIN_EMAIL` set, no admin
  password is generated.
- `GEMINI_API_KEY`: optional, only for the Secure AI Chat. Create **your own** at https://aistudio.google.com/apikey
  and keep it only in `.env`.
- `ADMIN_API_TOKEN` + `ADMIN_API_TOKEN_EXPIRES`: optional **read-only** token for scripts (`X-Admin-Token`, GET
  endpoints only, every use logged); it has no MFA, so it must expire within 90 days.
- `CONTACT_EMAIL` / `SECURITY_CONTACT`: the website's contact button and `/.well-known/security.txt`.

Everything else has a safe default and is explained in [`.env.example`](.env.example): HTTPS (`NEXGUARD_DOMAIN`,
`COOKIE_SECURE`, `PUBLIC_BASE_URL`, `ALLOWED_HOSTS`), SMTP for invitations and password reset, `ADMIN_MFA`,
`ADMIN_IDLE_MINUTES`, alerts (`ALERT_WEBHOOK_URL`, `ALERT_EMAILS`), SIEM (`SECURITY_LOG_SYSLOG`),
`UNAPPROVED_AI_MODE`, `DATA_RETENTION_DAYS`, `STATE_BACKEND` (shared state for several workers),
`LEDGER_CHECKPOINT_EVERY`, `METRICS_TOKEN` (Prometheus `/metrics`), `FORWARDED_ALLOW_IPS`, AI timeouts and models, pool sizes,
container limits.

The backend **refuses to start** with an empty, short (< 32 characters) or placeholder secret (including the
password inside `DATABASE_URL` and `DATA_ENCRYPTION_KEY`), with the database owner password visible to the API,
with removed legacy settings (`SHADOW_INGEST_TOKEN`, `DEMO_ALLOW_WEAK_PASSWORD`), with `DEBUG=true` on an HTTPS
deployment, with more than one worker process without `STATE_BACKEND=postgres`, with a malformed `SIGNING_KEY`, or with an unsafe `DATA_RETENTION_DAYS`, an invalid `ADMIN_MFA`,
a non-https `ALERT_WEBHOOK_URL` or an invalid `SECURITY_LOG_SYSLOG`. Never commit `.env` or share secrets in
screenshots or logs.

### Development vs production

`NEXGUARD_ENV=development` (the default) is what the command above gives you: strong generated secrets, port on
`127.0.0.1`, HTTP. It is never a *weak* configuration (no default passwords exist anywhere), but it is a local one.

For a real deployment set `NEXGUARD_ENV=production` in `.env`. Then:

- the `bootstrap` service **generates nothing**: `POSTGRES_PASSWORD`, `APP_DB_PASSWORD`, `DATA_ENCRYPTION_KEY` and
  `SIGNING_KEY` must be given explicitly (in `.env`, e.g. from `make env`, or as files placed in the secrets volume
  by your secret manager); a missing one stops the stack with a message naming it;
- no first-admin password is generated (set `ADMIN_EMAIL` / `ADMIN_PASSWORD`);
- the API refuses to start without `SIGNING_KEY`, without an `https://` `PUBLIC_BASE_URL`, with `DEBUG=true` or
  with `FILE_SCAN_ALLOW_UNLIMITED=true`.

Use the HTTPS profile (section 9) and keep the `.env` / secrets volume out of backups of the database.

**Upgrading an existing installation:** `docker compose up -d --build`. Your `.env` stays the source of truth (its
values are written into the secrets volume on every start), the `migrate` service applies new migrations, nothing is
deleted. If you start an old database volume **without** its `.env`, `migrate` stops with "cannot sign in to
PostgreSQL ... put the original POSTGRES_PASSWORD in .env" instead of generating a password that would not match.

## 2. Addresses

| Address | What | Who |
|---|---|---|
| http://localhost:8000/ | Website | everyone |
| http://localhost:8000/login/ | Sign in | everyone |
| http://localhost:8000/app/ | User Dashboard: Secure AI Chat, extension download, DLP policy | signed-in users |
| http://localhost:8000/admin/ | Admin Console | admins |
| http://localhost:8000/compliance/ | Compliance Center (GDPR, ν. 4624/2019, ePrivacy, NIS2, AI Act, CRA, DORA) | tenant members (admins on a fresh install) |
| http://localhost:8000/health | Liveness (the API answers) | everyone |
| http://localhost:8000/health/ready | Readiness (the API **and** PostgreSQL answer; used by the container healthcheck) | everyone |

The API documentation (`/docs`) is served only with `DEBUG=true`. For HTTPS see section 9. Diagnostics:
`docker compose ps`, `docker compose logs bootstrap migrate backend`.

Without Docker: start PostgreSQL, set `DATABASE_URL` (plus the secrets above), then
`cd backend && pip install --require-hashes -r requirements.txt && uvicorn main:app --port 8000`.

After updating the code: `docker compose up -d --build`. Never `docker compose down -v` (it deletes the database
and the generated keys).

## 3. Install the browser extension

1. User Dashboard → **Browser Extension** → download the Chrome or Firefox build.
   - Chrome / Edge / Brave: unzip, then `chrome://extensions` → *Developer mode* → *Load unpacked*.
   - Firefox: `about:debugging#/runtime/this-firefox` → *Load Temporary Add-on…* → pick the zip.
   - From a checkout, no download or build needed: *Load unpacked* → `browser-extension/src` (Chrome), or
     *Load Temporary Add-on…* → `browser-extension/src/manifest.json` (Firefox).
2. Admin Console → **Browser extensions** → enter the team → create a one-time enrolment code (valid 24 hours, shown once).
3. Extension settings → API URL `http://localhost:8000` (a remote server must use HTTPS) → paste the code → **Εγγραφή**.
4. Reload the open AI tabs.

Each install gets its own revocable credential, bound to its team on the server. Prompt Guard is mandatory (set by
the server, no switch). On an HTTPS deployment the downloaded build already knows this server (address and browser permission);
otherwise the extension asks for the permission once when you save a server address in its settings. This is the
developer-mode install for trying it out; for permanent use, `make package SERVER=https://…` and
sign / publish it ([`docs/browser-extension.md`](docs/browser-extension.md) → *Permanent installation*), then
force-install it by policy. Details, privacy and limits: same document.

## 4. How the policy decides

One DLP matrix (`backend/dlp/policy.py`) is used by the extension, the Secure AI Chat and the Admin Console; the User
Dashboard and the extension settings show it as served by `GET /api/policy` / `GET /api/shadow/policy`.

| Data category | Examples | Action |
|---|---|---|
| Credentials & secrets | API keys, passwords, private keys, JWT, connection strings | 🛑 BLOCK |
| Files that cannot be inspected | unknown / encrypted / corrupt / oversized files, OCR unavailable | 🛑 BLOCK |
| Protected company documents | a honeytoken from a confidential document | 🛑 BLOCK |
| Unapproved AI tools | only with `UNAPPROVED_AI_MODE=require` | 🛑 BLOCK |
| Payments | card PAN, CVV, expiry | 🛑 BLOCK |
| Sensitive personal data | ΑΦΜ, ΑΜΚΑ, ID card, passport, Π.Α., e-mail, mobile | ✂️ REDACT (reversible pseudonyms) |
| Health (GDPR Art. 9) | diagnoses, medical reports, biometric / genetic data | ⚠️ WARN |
| Bank accounts | IBAN, BIC/SWIFT, account numbers, payroll, invoices | ⚠️ WARN + ✂️ REDACT |
| Corporate confidential | NDAs, contracts, M&A, internal e-mails, prompt injection, source code | ⚠️ WARN |
| Basic data | full names, addresses | ✅ ALLOW |

The strictest action wins (BLOCK > WARN > REDACT > ALLOW). WARN needs the user's explicit confirmation, which is
recorded on the same incident. In the Secure AI Chat the whole conversation is scanned, not just the last message,
and the AI's reply is scanned before it is shown.

**Smart BLOCK.** A blocked prompt comes with a safe version in which each forbidden value is replaced by an
irreversible placeholder (`[REMOVED_API_SECRET]`). It is scanned again, offered only if it is no longer BLOCK, and
never sent automatically: the user puts it in the input box and Send checks it again.

**Detection.** Checksums where they exist (ΑΦΜ, IBAN mod-97, card Luhn), context for names and amounts, and
normalisation against evasion (zero-width characters, full-width digits, look-alike letters). Short questions
about a topic ("Τι είναι το NDA;") are not treated as leaks. The cases are in `backend/tests/regression/`.

## 5. Attached files

Every file attached on a guarded site (picker, drag & drop, paste) is held until the backend has checked it
(`POST /api/shadow/scan-file`). The real type is detected from the content; the text is extracted in an isolated
worker with CPU, memory and time limits: PDF (scanned PDFs through OCR), DOCX, XLSX, PPTX, XLS, CSV, TXT, JSON,
XML, PNG / JPEG / WEBP (local Tesseract OCR, Greek + English). Then the same policy applies:

| Policy | The file |
|---|---|
| BLOCK | is not attached |
| WARN | is attached after the user confirms |
| REDACT / WARN + REDACT | is **not** attached; its text goes into the message with pseudonyms (an image with such data is blocked) |
| ALLOW | is attached |

Unknown types (ZIP, executables, legacy `.doc`), encrypted or corrupt files, files over 10 MB or 100,000 characters,
decompression bombs, unsafe XML or an OCR timeout are **blocked and recorded** (`UNINSPECTABLE_FILE`). A file with no
readable text (a photo) needs confirmation. The file, its text and its name are never stored or logged.

## 6. Honeytokens and Safe Redirect

**Honeytokens: which document leaked.** Admin Console → *Honeytokens*: name a confidential document and pick a
value type (ΑΦΜ, IBAN, card, e-mail, API key). NexGuard generates a realistic decoy, shows it once and keeps only a
keyed fingerprint. Put the value in the document. If text containing it is sent to an AI service (typed, pasted or in
a file), the send is blocked and the hit names the document, the service and the team.

**Safe Redirect: from Shadow AI to the company AI.** Mark an AI service UNAPPROVED in *Shadow AI Radar*. On that site
the extension offers to continue in the company Secure AI Chat, for a prompt or for an attached file's text: the text
travels through a one-time link valid for two minutes (kept in memory, never stored), lands in the chat input and is
checked again when sent. `UNAPPROVED_AI_MODE`: `offer` (default, the user may stay), `require` (sending to
UNAPPROVED services is blocked by the server) or `off`. *Safe Redirect* in the Admin Console shows visits →
redirects → completed, per tool and team.

## 7. Admin Console

- **Investigation Center**: queue with severity, AI service, category, action and status; acknowledge → investigate → resolve
  (a resolution category and reason are required); technical analysis, related incidents, leak source (honeytoken)
  and an activity log under the signed-in admin's name. Filtering, triage order (open work: highest risk, then
  longest waiting) and paging are done by the server, so every incident is reachable; **⤓ CSV** exports what the
  filters select (metadata only, up to 10,000 rows, spreadsheet-formula safe). Clean scans are stored as
  `AUTO_CLOSED` and not queued.
- **Data Intelligence**: findings per category (personal, financial, credentials, business, medical) for 1 h / 24 h /
  7 days, with trend and per-service breakdown. Types and counts only.
- **Shadow AI Radar**: which AI services are visited, by which teams, and each one's status (approved / review /
  unapproved). The extension reports only the domain, its install and team, never paths, titles or content.
- **DLP Policy**, **Safe Redirect**, **Honeytokens** (with the status of the real-time alert channels and a test
  alert), **Browser extensions** (enrolment codes, installs, revoke) and **Users** (invite, roles, disable, delete,
  reset someone's MFA; at least one active admin always remains).

**Sign-in.** Password, then for administrators a 6-digit code from an authenticator app (Microsoft / Google
Authenticator, Authy, 1Password…). An admin without one sets it up at the first sign-in and receives 8 single-use
recovery codes, shown once. Admin sessions are valid only if their sign-in passed that step, end after
`ADMIN_IDLE_MINUTES` (30) without use and last at most 8 hours. Any user can turn MFA on, and change their
password (current password + code), from the account card; both sign out their other sessions. A lost phone:
another admin presses *Επαναφορά MFA*. Forgotten password: *Ξέχασες τον κωδικό;* on the sign-in page sends a
30-minute link (needs SMTP; same answer whether the account exists). Wrong passwords or codes: 5 per account and
IP, 50 per account, 30 per IP, per 15 minutes, so nobody can lock an admin out from elsewhere.
`ADMIN_MFA=optional` makes MFA optional for admins too (not recommended).

**Real-time alerts.** A honeytoken leak or a CRITICAL incident is sent at once to `ALERT_WEBHOOK_URL` (Microsoft
Teams, Slack or any JSON endpoint) and/or `ALERT_EMAILS`: event, incident number, AI service, team, finding types,
document name. Never prompts, files or values. Duplicates are merged and floods capped.

Users can also be managed from the command line:

```bash
docker compose exec backend python manage_users.py create maria@company.gr --name "Μαρία" --role user
docker compose exec backend python manage_users.py list
```

## 8. Secure AI Chat

`/app/` sends the conversation to `POST /api/chat`: scanned as a whole, values pseudonymised, the provider called, the
reply scanned and the values restored for the user only. The providers and models offered come from
`GET /api/providers`. The gateway currently implements **Google Gemini** only (`backend/ai/gateway.py`; models from
`GEMINI_MODELS` / `GEMINI_MODEL`); a provider is one adapter module plus one registry entry, and the dashboard
offers it without changes. Each AI call is limited to `AI_TIMEOUT_S` (30 s) and at most `AI_MAX_CONCURRENT` (4) run
at once, so a slow provider cannot stall the extension's checks; the rest get "busy, try again".

## 9. Operations

**Data retention.** Incidents (with their activity log), Shadow AI events, honeytoken hits, Safe Redirect records,
account activity and the security-policy audit older than `DATA_RETENTION_DAYS` (default 365) are deleted at
start-up and then daily. `0` keeps everything; values below 30 are refused. Users, extension installs,
honeytokens and the AI inventory are configuration and are not purged.

**Backups** (encrypted; `openssl` and `sha256sum` on the host):

```bash
read -rs BACKUP_PASSPHRASE && export BACKUP_PASSPHRASE       # not stored anywhere by NexGuard
make backup                                                    # backups/nexguard-<date>.dump.enc + .sha256
make restore FILE=backups/nexguard-<date>.dump.enc CONFIRM=yes # checks, decrypts, replaces the data
```

The dump is encrypted with AES-256 (PBKDF2, 600,000 rounds) before it touches the disk, has a checksum, and
`backups/` is git-ignored with owner-only files. It does not contain `DATA_ENCRYPTION_KEY`: keep that key and the
passphrase apart from the backups. A stolen backup then reveals neither the data nor the MFA secrets; a restore
without the key works, but users must set up MFA again.

**The secrets volume.** With the Docker-first start, the keys live in the `nexguard_secrets` volume (not in `.env`).
Keep a copy of it apart from the database backups, e.g. `make backup-secrets` (an encrypted tar with the same
passphrase). Losing it means: the old database volume cannot be opened by `migrate` (owner password), MFA must be
set up again (encryption key) and extensions must be enrolled again (signing key).

**Personal data (GDPR).** *Users → Δεδομένα* exports everything kept about a person as JSON (Art. 15 / 20); every
user can download their own from the account card. Deleting a user replaces their e-mail with an anonymous label
(`deleted-user:…`) in every table (Art. 17), so statistics stay but name nobody; the container logs rotate away
within days. Incidents store no prompts, files or values in the first place.

**Database accounts.** The API connects as `APP_DB_USER`, which can read and write rows and nothing else (no
schema changes, no roles, no server files or programs, no `TRUNCATE`); `migrate` and backups use the owner. The
CI checks both sides against a real PostgreSQL.

**Containers.** The backend runs with a memory / CPU / process limit (`BACKEND_MEM_LIMIT`, `BACKEND_CPUS`) and both
containers rotate their logs (5 × 10 MB). `docker compose ps` shows the backend *unhealthy* when PostgreSQL is
unreachable (`/health/ready`).

**HTTPS.** The bundled Caddy front gets and renews a certificate automatically: set `NEXGUARD_DOMAIN` (a DNS name
pointing at the host, ports 80/443 open) and the settings listed for it in `.env.example`, then
`docker compose --profile https up -d` (`deploy/Caddyfile`). With your own reverse proxy instead: set
`COOKIE_SECURE=true`, `PUBLIC_BASE_URL=https://…`, `ALLOWED_HOSTS` and `CORS_ORIGINS`, and
`FORWARDED_ALLOW_IPS` to the proxy's address. Without the last one every client appears as the
proxy: the login throttle (per account and IP) would then count all users as one IP. Never set `FORWARDED_ALLOW_IPS=*` on an exposed port. With HTTPS the server also sends HSTS
(`Strict-Transport-Security`, one year).

**Security events to a SIEM.** `SECURITY_LOG_SYSLOG=udp://host:514` (or `tcp://`) sends a copy of every security
event (sign-ins, blocks, MFA, exports, failed alerts…) as the same sanitised JSON line.

**Scaling.** Pending MFA sign-ins, Safe Redirect links, rate limits and the alert outbox live in the shared state
store. `docker-compose.yml` uses `STATE_BACKEND=postgres`, so several workers (`WEB_CONCURRENCY`) or several backend
containers behind a load balancer work without sticky sessions. With `STATE_BACKEND=memory` only one process is
allowed (`WEB_CONCURRENCY` > 1 is refused at start-up).

**Troubleshooting.**
- `docker compose logs migrate` shows `cannot sign in to PostgreSQL`: the database volume was created with a
  different `POSTGRES_PASSWORD` than the one now in `.env` / the secrets volume; put the old one in `.env`.
- `docker compose logs bootstrap` lists, by name only, which secret was generated, kept or taken from `.env`; with
  `NEXGUARD_ENV=production` it names every missing one.
- The backend log says the schema is missing: run `docker compose up migrate` (it runs before the backend anyway).
- Database problems answer `503` with a clear message; the backend log says what to fix.
- `make backup` / `make restore` need `openssl` on the host (Linux, macOS and Git Bash all have it).
- Open the dashboards through the backend (`http://localhost:8000/...`), not from files, and do not mix
  `localhost` with `127.0.0.1`. A request whose Host is not in `ALLOWED_HOSTS` is rejected.

## 9a. Compliance Center

`/compliance/` organises the work on GDPR, the Greek employee-privacy rules (ν. 4624/2019), ePrivacy (ν. 3471/2006),
NIS2 (ν. 5160/2024), the AI Act, the CRA and optionally DORA: organisation profile → proposed applicability (with
reasons) → decision and review by a second person → requirement statuses, registers with legal deadlines, versioned
evidence (automatic collectors for NexGuard's own controls), remediations and CSV / HTML (print → PDF) reports.
On a fresh installation the platform admins are its `compliance_admin`s; they add DPO, security officer, legal
reviewer, auditor and executive members. It never declares the organisation compliant, and its catalogues are
drafts until legally reviewed. Details: [`docs/compliance.md`](docs/compliance.md).

## 10. Tests

```bash
make test          # backend (pytest) + extension (node --test)
make lint          # bandit + ruff
```

About 600 tests, organised around how the product is used: realistic workplace prompts and pasted documents
(`backend/tests/regression/data/realistic_prompts.json`, `injection_cases.json`), the API, the database, the
pages in a real browser and the extension. Case lists are table-driven (`security.helpers.each`): one test
checks every row and reports all failing rows together.

Every CI run also publishes the full per-test results as the `security-test-results` artifact
([`docs/security/SECURITY_TEST_RESULTS.md`](docs/security/SECURITY_TEST_RESULTS.md) is the copy from the latest
release). CI (`.github/workflows/security.yml`) also runs the pre-commit hooks, gitleaks, pip-audit, the PostgreSQL
integration tests, real-browser
tests (Chromium) of the four pages with the production CSP and of the extension's Prompt Guard on a simulated chat
page, and a Docker build scanned by trivy.

## 11. Limits

NexGuard is a security-first prototype, **not a certified DLP product**. Pattern-based detection can miss data that is
paraphrased, translated, split across messages or hidden in images OCR cannot read. The extension is a browser-side
control: it cannot stop someone who removes it or uses another browser, device, app or API client. Pair it with
managed browsers (force-install, `managed_schema.json`) and network egress controls. The full list is in
[`SECURITY.md`](SECURITY.md) → *Known limitations*.
