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
Back up both volumes ([`docs/operations.md`](docs/operations.md)).

Why a volume and not generated environment variables: Compose interpolates `${VARS}` before any container starts,
so no container can create variables for the others. The services therefore read their secrets from files
(`POSTGRES_PASSWORD_FILE` natively in PostgreSQL, `NAME_FILE` in the API via `backend/core/runtime_secrets.py`).

### Settings, production and upgrades

Create `.env` only for what you want to change (`cp .env.example .env`); every setting has a safe default and is
explained in [`.env.example`](.env.example). The backend **refuses to start** with a weak, missing or placeholder
secret or an unsafe combination of settings. Production (`NEXGUARD_ENV=production`), HTTPS, upgrades, backups,
retention, GDPR exports, scaling and troubleshooting: [`docs/operations.md`](docs/operations.md).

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

The API documentation (`/docs`) is served only with `DEBUG=true`. For HTTPS see [`docs/operations.md`](docs/operations.md). Diagnostics:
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

Encrypted backups (`make backup` / `make restore`), the secrets volume, data retention, GDPR exports and erasure,
database accounts, container limits, HTTPS (bundled Caddy or your own proxy), SIEM export, scaling and
troubleshooting: [`docs/operations.md`](docs/operations.md).

## 10. Compliance Center

`/compliance/` organises the work on GDPR, the Greek employee-privacy rules (ν. 4624/2019), ePrivacy (ν. 3471/2006),
NIS2 (ν. 5160/2024), the AI Act, the CRA and optionally DORA: organisation profile → proposed applicability (with
reasons) → decision and review by a second person → requirement statuses, registers with legal deadlines, versioned
evidence (automatic collectors for NexGuard's own controls), remediations and CSV / HTML (print → PDF) reports.
On a fresh installation the platform admins are its `compliance_admin`s; they add DPO, security officer, legal
reviewer, auditor and executive members. It never declares the organisation compliant, and its catalogues are
drafts until legally reviewed. Details: [`docs/compliance.md`](docs/compliance.md).

## 11. Tests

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

## 12. Limits

NexGuard is a security-first prototype, **not a certified DLP product**. Pattern-based detection can miss data that is
paraphrased, translated, split across messages or hidden in images OCR cannot read. The extension is a browser-side
control: it cannot stop someone who removes it or uses another browser, device, app or API client. Pair it with
managed browsers (force-install, `managed_schema.json`) and network egress controls. The full list is in
[`SECURITY.md`](SECURITY.md) → *Known limitations*.
