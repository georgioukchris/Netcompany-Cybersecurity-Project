# AI Shield — Secure AI Gateway

> **v2.0 security hardening (NO SCAN — NO SEND).** Highlights: linear-time scanner (20,000 characters in
> ~0.3 s instead of 82–103 s), Unicode/obfuscation-resistant detection, inspection of **all** attachment types
> (PDF, DOCX, XLSX, PPTX, XLS, CSV, TXT, JSON, XML, PNG/JPEG/WEBP with local OCR), mandatory server-driven
> Prompt Guard, per-install revocable extension credentials (no shared token), real values never written into
> the AI site's page, request-size limits / rate limiting / concurrency limits, start-up rejection of weak secrets.
> See `SECURITY.md`, `docs/security/REMEDIATION_PLAN.md` and `docs/security/SECURITY_REPORT.md`.

AI Shield is a FastAPI + PostgreSQL gateway. The user dashboard sends prompts to the backend; the backend scans the complete conversation context, applies the existing policy, redacts configured personal data, and only then calls the selected AI provider. Provider responses are scanned before being returned.

## Repository layout

| Path | What |
|---|---|
| `backend/` | FastAPI service: `main.py` wires the app, `api/` holds the routers, the DLP engine is in `scanner.py`, `policy.py`, `file_scan.py` … |
| `browser-extension/` | Chrome and Firefox (MV3) builds of the extension |
| `config/providers.json` | The list of guarded AI services |
| `database/init.sql` | Schema and catalog seed |
| `frontend/` | Website, login, user and technical dashboards |
| `docs/` | [Architecture & how to extend](docs/architecture.md), extension guide, security reports |

Shortcuts: `make up`, `make test`, `make help`. Contribution rules: [`CONTRIBUTING.md`](CONTRIBUTING.md).

## 1. Configure

```bash
cp .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(32))"   # run once per secret
```

Open `.env` and set:
- `POSTGRES_PASSWORD` — **required**, 32+ random characters.
- `ADMIN_EMAIL` / `ADMIN_PASSWORD` — the first administrator (password: 12+ characters, upper and lower case, a digit; common passwords are rejected).
- `GEMINI_API_KEY` — optional, only for the Secure AI Chat; create **your own** at https://aistudio.google.com/apikey and keep it only in `.env`.
- `ADMIN_API_TOKEN` — optional **read-only** automation token (GET endpoints only). Leave empty to disable.

The backend **refuses to start** if a secret is empty, shorter than 32 characters, a known placeholder
(`change_this_admin_token`, `my_token`, …), or if legacy settings are present (`SHADOW_INGEST_TOKEN`,
`DEMO_ALLOW_WEAK_PASSWORD`). There is no shared extension token any more: each browser extension is enrolled
individually (section 6). Never commit `.env`, put keys in frontend code, or share secrets in screenshots/logs.

## 2. Run with Docker

```bash
docker compose up --build
```

Open:
- Website: http://localhost:8000/
- Sign in: http://localhost:8000/login/ (first admin: `ADMIN_EMAIL` / `ADMIN_PASSWORD` from `.env`, see section 6b2)
- User chat: http://localhost:8000/app/ (signed-in users)
- Admin Console: http://localhost:8000/admin/ (admins)
- API docs: only with `DEBUG=true` (disabled by default)
- Health: http://localhost:8000/health

`ADMIN_API_TOKEN` is only for read-only scripts (`X-Admin-Token`, GET only); people sign in at /login and every change is made by a named admin.

## 3. Run backend without Docker

Start PostgreSQL first, then:

```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

Set `DATABASE_URL`, `GEMINI_API_KEY`, and `ADMIN_API_TOKEN` in the environment before starting.

## 4. Current functionality

- `GET /api/providers` — supported providers and models (Gemini in this version).
- `POST /api/scan` — prompt scan; **requires** a signed-in session or an enrolled extension credential (identity comes from the session/credential, never from the body). Rate-limited, max 20,000 characters.
- `POST /api/chat` — signed-in users: scan the whole conversation, apply policy, pseudonymize (also values recognised only in context), call Gemini, scan the response.
- `GET /api/admin/*` — admin session, or the read-only `X-Admin-Token` (GET only).
- `GET /api/shadow/catalog` — AI domain catalog consumed by the extension (public, non-sensitive).
- `POST /api/shadow/events`, `/api/shadow/scan-prompt`, `/api/shadow/scan-file`, `GET /api/shadow/policy` — enrolled extension only (`Authorization: Bearer ngx1.…`).
- `POST /api/extension/enroll` (one-time code → credential), `POST /api/extension/rotate`, `GET /api/extension/policy` (server-side Prompt Guard policy).
- `POST /api/admin/installs/enroll-code`, `GET /api/admin/installs`, `POST /api/admin/installs/{id}/revoke`, `GET /api/admin/security-audit` — extension identities and the security-policy audit trail.
- `GET /api/admin/shadow/inventory`, `GET /api/admin/shadow/events`, `PATCH /api/admin/shadow/tools/{id}` (audited), `POST /api/admin/shadow/demo-seed`.

Request bodies above 2 MB (15 MB for file scans) get `413`; floods get `429`; a saturated scanner answers `503` and the extension then sends nothing.

Example chat request:

```json
{
  "provider": "gemini",
  "model": "gemini-2.5-flash",
  "messages": [
    {"role": "user", "content": "Explain zero trust security."}
  ],
  "confirm_warning": false
}
```

## 4b. Smart BLOCK — safe rewrite (v2.1)

A BLOCK is no longer a dead end. When a prompt is blocked (API keys, passwords, private keys,
connection strings, card data), AI Shield also returns a **safe version**: the same text with each
forbidden value replaced by an irreversible placeholder such as `[REMOVED_API_SECRET]`.

- The safe version is **scanned again** and is offered only if it is no longer BLOCK.
- It is **never sent automatically**. In the extension the user sees it in the BLOCK dialog; in the Secure AI Chat it appears under the decision with a *«Χρήση ασφαλούς εκδοχής»* button. Either way it goes into the input box, and pressing Send runs the full check again. Remaining personal data (ΑΦΜ, IBAN …) is then pseudonymized as usual.
- Removed values are never stored or restored. The rewritten text is never logged; the log only records that an offer was made.
- Files are not rewritten (a blocked file stays blocked). In a chat, only the last message is rewritten, and only if no earlier message contains a blocked value.
- `safe_rewrite` is returned by `/api/scan`, `/api/shadow/scan-prompt`, `/api/shadow/policy-preview` and blocked `/api/chat` responses, as `{text, removed: [{type, label, count}], action_after, reason_after}` or `null`.

## 4c. Honeytokens & Safe Redirect (v2.3)

**Honeytokens — which document leaked.** In the Admin Console → *Honeytokens*, name a confidential document and
pick a value type (ΑΦΜ, IBAN, card, email, API key). NexGuard generates a realistic decoy, shows it once, and keeps
only a keyed fingerprint. Put the value in the document. If text containing it is ever sent to an AI service
(typed, pasted, or in an attached file), the send is blocked and the hit names the document, the AI service and the
team. Users see only "δεδομένα από προστατευμένο εταιρικό έγγραφο".

**Safe Redirect — Shadow AI to the company AI.** Mark an AI service UNAPPROVED in *AI Shadow Radar*. On that site the
extension offers to continue in the company Secure AI Chat: the question moves through a one-time, two-minute link
(never stored), lands in the chat input, and is pseudonymised when sent. `UNAPPROVED_AI_MODE` = `offer` (default:
the user may stay), `require` (sending to UNAPPROVED services is blocked by the server) or `off`.
*Safe Redirect* in the Admin Console shows visits → redirects → completed, per tool and team.

Details: [`docs/architecture.md`](docs/architecture.md).

## 5. Policy behavior

- `ALLOW`: forwards the message.
- The DLP matrix in `backend/policy.py` (`POLICY_RULES`, shown in the Technical Dashboard → *DLP Policy*):

| Data category | Types | Action |
|---|---|---|
| Credentials & secrets | API keys, passwords, private keys, JWT, connection strings | 🛑 BLOCK |
| Payments | card PAN, CVV, expiry | 🛑 BLOCK |
| Sensitive PII | ΑΦΜ, ΑΜΚΑ, ID card, passport, Π.Α., e-mail, mobile, masked card | ✂️ REDACT (reversible pseudonyms) |
| Health (GDPR Art. 9) | diagnoses, medical reports, biometric / genetic | ⚠️ WARN |
| Bank accounts | IBAN, SWIFT/BIC, account numbers, payroll, invoices / tax documents | ⚠️ WARN + ✂️ REDACT |
| Corporate confidential | NDAs, contracts, M&A, internal e-mails, confidential, prompt injection, source code | ⚠️ WARN |
| Basic data | full name, addresses | ✅ ALLOW |

  The strictest action wins (BLOCK > WARN > REDACT > ALLOW). A confirmed WARN marks the same incident as
  "confirmed by the user". ALLOW scans are logged as `AUTO_CLOSED`. Email, mobile, account numbers, card expiry
  and financial documents are not in the original table; they follow the closest row.
- `WARN`: asks for explicit confirmation in the UI.
- `BLOCK`: does not call the provider.

The entire conversation sent to the provider is scanned, not just the newest message. The response is also scanned. Detected API secrets in a response cause the response to be blocked; detected personal data is redacted.

## 5b. What the scanner detects

| Category | Detected (all are pseudonymized, e.g. `[AFM_001]`) |
|---|---|
| Personal data (PII) | ΑΦΜ (9 digits, checksum), ΑΜΚΑ (11 digits), Προσωπικός Αριθμός Π.Α. (3 + ΑΦΜ), ID card (old `Χ-123456` and `ΑΚ 482913`), passport (`AB1234567`), full name next to an address / mobile / email / identifier, street addresses, personal email, mobile & landline phones |
| Financial | IBAN (esp. `GR…`), BIC/SWIFT (labelled, or Greek `xxxxGRxx`), card PAN (Luhn), expiry, CVV/CVC, account numbers, payroll amounts, invoice numbers and amounts inside invoices / tax returns / εκκαθαριστικά / payslips |
| Health (GDPR Art. 9) | diagnoses, medication & dosages, lab results, medical reports (γνωματεύσεις), biometric & genetic data (DNA, BRCA, fingerprints, facial recognition) |
| Credentials | passwords, AWS / Google Cloud / Stripe / OpenAI / GitHub / Slack keys, JWT, `Bearer`/`Basic` tokens, GCP service-account keys, SSH / SSL / PGP private keys (`.pem`), DB connection strings (URI and `Server=…;Password=…`) |
| Business confidential | NDAs, contract clauses, M&A / due diligence / term sheets, unpublished press releases & embargoes, management e-mails, board minutes, internal memos, «εμπιστευτικό» material |

Whole-line categories (health, contracts, internal communications) ignore short definitional questions such as
«Τι είναι το NDA;» unless they contain personal markers («μου», «μας») or numbers. Tests: `backend/tests/test_categories.py`.

## 6. AI Shadow Radar (new)

The Shadow Radar adds an opt-in browser extension and an AI-domain inventory.

### Install the browser extension

Easiest: open the User Dashboard (`http://localhost:8000/app/#extension`) → **Browser Extension** and download
the Firefox or Chrome build (`/downloads/ai-shield-firefox.zip`, `/downloads/ai-shield-chrome.zip`, built on
request from `browser-extension/`). Firefox: *about:debugging → Load Temporary Add-on* and pick the zip as is.
Chrome/Edge: extract it, then *chrome://extensions → Developer mode → Load unpacked*. Manual steps:

**Firefox (the Firefox build is included):**
1. Open `about:debugging#/runtime/this-firefox`.
2. Select **Load Temporary Add-on…**.
3. Choose `browser-extension/firefox/manifest.json`.
4. Open the extension's **AI Shield — Shadow Radar** options page.

**Chrome / Chromium / Edge:**
1. Open `chrome://extensions` (or the browser's equivalent).
2. Enable **Developer mode** and select **Load unpacked**.
3. Choose the `browser-extension/chrome/` folder.
4. Open the extension's **Details → Extension options** page.

**Enrol the extension (per-install credentials):**
1. Admin Console → **Browser extensions** → enter the team → **Νέος κωδικός εγγραφής**. The one-time code is valid for 24 hours and shown once.
2. Extension options → API Base URL `http://localhost:8000` (remote servers require HTTPS) → paste the code → **Εγγραφή**.
3. The install receives its own credential (`ngx1.<install>.<secret>`), bound to the team on the server. It expires after 30 days and is rotated automatically; re-using an old (rotated) credential revokes the install. Admins can revoke any install from the same panel.
4. Reload any open ChatGPT / Gemini / Claude tabs.

Prompt Guard is **mandatory**: it is set by the server policy (`GET /api/extension/policy`) and has no switch in the extension. Without enrolment, or when the backend cannot be reached, nothing is sent. Managed deployments can push `apiBase` and `enrollmentCode` through enterprise policy (`chrome.storage.managed`, schema in `browser-extension/chrome/managed_schema.json`) and force-install the extension so users cannot remove it.

### What it collects

The extension checks tab navigation and sends only the matched hostname, a random extension-install identifier (hashed by the backend), and an optional team label. It does **not** send URL paths, query parameters, page titles, prompt text, page content, cookies, form values, or keystrokes. A visit is a domain-visit signal; it does not prove that a prompt was submitted or that the AI service was actively used.

The starter inventory is a demo policy. Change each tool's status in the Technical Dashboard to reflect the organisation's approved-provider list. The catalog detects known or administrator-registered domains; it cannot automatically classify every unknown website as an AI tool without additional proxy/DNS intelligence.

### Synthetic demonstration

Use **Demo data** in the Shadow Radar panel to insert synthetic events for several synthetic team labels. These records are marked `synthetic-demo` and must not be presented as real employee activity.

### Extension security note

Each install has its own revocable, expiring, rotating credential; only SHA-256 hashes are stored on the server. The team label is bound server-side at enrolment, so users cannot attribute events to other teams. Real values from the pseudonym vault are never written into the AI website; they are shown only in the extension's own **Restore** view (toolbar icon). The extension is still a browser-side control: see `SECURITY.md` → *Known limitations*.

Supported AI services: ChatGPT, Gemini and Claude (site-specific guard), plus Copilot, Perplexity, DeepSeek and Mistral Le Chat (generic guard, catalogued as UNAPPROVED shadow AI). The catalog is fixed in `database/init.sql`
(a database constraint rejects any other provider; existing volumes are cleaned on start) and the
admin "register a tool" form/endpoint has been removed. Admins can still change each tool's status.

## 6b. Technical Dashboard: Data Intelligence & Investigation Center

**Sensitive Data Intelligence** (`GET /api/admin/intelligence?hours=1|24|168`, trend per 5 min / hour / day): findings grouped into five
categories (Personal, Financial, Credentials, Business, Medical) with counts, percentages, a daily trend
and a per-AI-provider breakdown. Only finding *types and counts* are aggregated; prompts, matched values
and pseudonym mappings are never stored or returned. A table view is available for every chart.

**Incident Investigation Center**: each incident has ID, severity, AI provider, detection category,
policy action, timestamp and investigation status.

| Action | Allowed from | Result |
|---|---|---|
| `ACKNOWLEDGE` | OPEN | ACKNOWLEDGED, assigned to the analyst |
| `INVESTIGATE` | OPEN, ACKNOWLEDGED | INVESTIGATING + full technical analysis |
| `RESOLVE` | OPEN, ACKNOWLEDGED, INVESTIGATING | RESOLVED; requires a resolution category and a reason (≥10 chars) |

- `POST /api/admin/incidents/{id}/actions` — `{action, analyst, note?, resolution_category?}`; invalid transitions return 409.
- `GET /api/admin/incidents/{id}` — incident, technical analysis (findings by category, data exposure,
  provider Shadow-AI status, related incidents ±24h, recommendations) and the activity timeline.
- States and the activity log are stored in PostgreSQL (`incidents.status…`, `incident_activity`);
  existing volumes are upgraded automatically on start.
- Clean scans (ALLOW with no findings) are stored as `AUTO_CLOSED` and are not shown in the queue.
- Set your analyst name in the dashboard's **Settings**; it is recorded on every action.

## 6b0. v1.9.3 — no more bare "Σφάλμα 500"

- On startup the backend waits for PostgreSQL (up to ~30 s) and upgrades old account tables (missing columns made `/login` fail with 500).
- Database problems now return `503` with a clear message, and the backend log says what to fix (`docker compose logs backend`). If the schema step failed at startup, the next request retries it automatically.
- `DATABASE CONNECTION FAILED ... POSTGRES_PASSWORD` in the log means the database volume was created with a different password than the one now in `.env`: put the old password back, or (local demo, data is lost) `docker compose down -v`.

## 6b2. NexGuard website & login (v1.9.0)

| Address | What | Who |
|---|---|---|
| `http://localhost:8000/` | Public website (product, capabilities, contact) | everyone |
| `http://localhost:8000/login/` | Sign in | everyone |
| `http://localhost:8000/app/` | User Dashboard (Secure AI Chat, extension download) | signed-in users and admins |
| `http://localhost:8000/admin/` | Admin Console | admins only |

**First admin:** set `ADMIN_EMAIL` and `ADMIN_PASSWORD` in `.env` (at least 12 characters with upper case, lower case and a number; common passwords are rejected) and start the stack: the account is created on startup.

If `ADMIN_EMAIL` names an account that already exists and there is no active administrator yet, that account is made admin on startup — **unless its configured password does not meet the policy**.

**No weak demo accounts:** the former `test/test` demo user and `DEMO_ALLOW_WEAK_PASSWORD` were removed. A `DEMO_USER_EMAIL` / `DEMO_USER_PASSWORD` pair is still accepted, but the password must pass the same policy.

**Registering users (Admin Console → Χρήστες):** enter the email, name and role (User / Administrator) and press *Εγγραφή & πρόσκληση*. The person receives an invitation email (valid 72 hours, single use) and sets their own password at `/login/#invite=…`; nobody else ever sees it. Without SMTP the console shows the invitation link to copy and pass on. From the same table: change role (effective immediately), resend an invitation, disable (signs the user out everywhere) / enable, delete. You cannot remove your own admin access, and at least one active administrator always remains. Every change is recorded in *Ιστορικό λογαριασμών*.

The same from the command line:
```bash
docker compose exec backend python manage_users.py create maria@company.gr --name "Μαρία" --role user
docker compose exec backend python manage_users.py list
docker compose exec backend python manage_users.py set-password maria@company.gr
docker compose exec backend python manage_users.py disable maria@company.gr
```
The Admin Console now works with the admin's session: no admin token in the browser, and every investigation action is recorded under the signed-in admin's name. `ADMIN_API_TOKEN` still works for scripts/API (`X-Admin-Token` header).


**Google sign-in:** the unfinished Google OAuth helper code (no routes) was removed in v2.1.1 (audit NG-17); its leftovers (users-list "Google" method, `manage_users.py --google-only`) were removed in v2.2.0. Sign-in is by password only.

**Security:** scrypt password hashes; sessions in an HttpOnly, SameSite=Lax cookie (8 hours, or 14 days with "remember me"), stored only as SHA-256; sessions revoked on logout, password reset, role change and disable; 5 wrong passwords lock the account for 15 minutes; failed logins are logged; CSRF origin check; no open redirects. Behind HTTPS set `COOKIE_SECURE=true`, `PUBLIC_BASE_URL=https://…` and `ALLOWED_HOSTS`.

## 6c. File attachments — all types (v2.0)

When a user attaches **any** file on ChatGPT, Gemini or Claude (file picker, drag & drop or paste, including pasted screenshots), the extension holds it back and sends it only to the AI Shield backend (`POST /api/shadow/scan-file`, per-install credential). The backend:

1. detects the **real** type from the content (magic bytes / structure) — a file whose extension does not match its content is blocked;
2. extracts the text in an **isolated worker process** (fresh `python -I`, CPU/memory limits, 25 s wall-clock timeout): PDF (`pypdf`; scanned PDFs are OCR'd), DOCX/XLSX/PPTX (own OOXML reader with `defusedxml`, zip-bomb limits), XLS (`xlrd`), CSV/TXT/JSON/XML (encoding, depth and DTD/XXE checks), PNG/JPEG/WEBP (local Tesseract OCR, Greek + English);
3. applies **the same DLP policy as prompts**.

| Policy | What happens to the file |
|---|---|
| BLOCK | Not attached. |
| WARN | The user must confirm; then the original is attached. |
| REDACT / WARN_REDACT | The file is **not** attached; its text is put in the message with pseudonyms (`[AFM_001]`). Images with such data are **blocked** (values cannot be removed from pixels). |
| ALLOW | The original file is attached. |

NO SCAN — NO SEND: unknown/unsupported types (ZIP, executables, legacy `.doc`), encrypted or corrupt files, files over 10 MB or 100,000 characters of text, decompression bombs, unsafe XML, OCR unavailable or a timeout → **blocked and recorded as an incident** (`UNINSPECTABLE_FILE`). Files with no readable text at all (e.g. a photo) → WARN, recorded. The file, its text and its name are never stored or logged.

## 6d. Security hardening (v1.7.5)

- **No third-party requests:** the dashboards' fonts (Poppins, DM Sans, SIL OFL) are bundled in `frontend/*/fonts/`; nothing is loaded from Google or any CDN.
- **Security headers** on every response: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`; the dashboards also get a strict `Content-Security-Policy` (`script-src 'self'`, `font-src 'self'`, `frame-ancestors 'none'`, `object-src 'none'`).
- **Authentication first:** admin, scan and extension endpoints authenticate through FastAPI dependencies (`require_admin`, `require_scan_client`, `require_extension`), so an unauthenticated request always gets `401` and never the request schema.
- **Extension 1.4.2:** before every send it waits for the page's editor state to settle and verifies that exactly the scanned text is in the composer; if the text changed after the scan, nothing is sent.

## 7. Important limitations before production

NexGuard is a security-first DLP prototype, **not a certified DLP product**. Pattern-based detection is much harder to evade after v2.0, but it can still miss data that is paraphrased, translated, split across messages in creative ways, or hidden in images the OCR cannot read. The browser extension cannot stop a user who uninstalls it, uses another browser/profile/device or the providers' native apps; pair it with enterprise browser policy (force-install) and network egress controls. See `SECURITY.md` for the full list and `REMEDIATION_PLAN.md` for the remaining items.

Audit records store metadata/findings only, not raw prompts, replies, file contents, file names or API keys. Shadow Radar stores AI domain, event time, team label (bound to the install), install id, source, and the policy status at the time of the event.

## Shadow Radar Prompt Guard (v1.1)
See `docs/browser-extension.md` for setup. Domain discovery is separate from optional pre-send prompt scanning.


## Troubleshooting: API CONNECTION / CORS

Open the admin dashboard through the backend, preferably at `http://localhost:8000/admin/` (not by opening the HTML file and not by mixing `localhost` with `127.0.0.1`). The technical dashboard now uses same-origin relative API requests when served by FastAPI, so an old API Base URL saved in browser local storage cannot redirect it to a different origin. CORS is limited to `CORS_ORIGINS`; the extension calls the API from its background worker under `host_permissions` and needs no CORS entry. Requests with a Host header not in `ALLOWED_HOSTS` are rejected (DNS-rebinding protection).

After updating, rebuild/recreate the backend with `sudo docker compose up --build -d --force-recreate backend`. Do not run `docker compose down -v`; that would delete the PostgreSQL volume. If API CONNECTION then shows `401 Unauthorized`, the CORS connection is fixed and the remaining issue is authentication: sign in at `/login/`.


## Firefox Prompt Guard — local-only mode

For the single-user Docker setup, the Prompt Guard sends the prompt only to the local backend at `http://localhost:8000/api/shadow/scan-prompt`. It does not call the OpenAI API and does not need an OpenAI API key. The user continues using their normal ChatGPT.com login/session. Follow `docs/browser-extension.md` for the Firefox install and policy behavior.

The Docker host port is bound to `127.0.0.1:8000` so this local demo is not exposed to the LAN. Each extension install authenticates with its own enrolled credential; it is not a provider API key. If the scanner is unavailable, nothing is sent (there is no "send unscanned" option).

This extension is a best-effort browser UI control, not a network-level enforcement boundary. A user can disable it, providers can change their page DOM, and other send paths/devices/API clients are outside its coverage. Do not describe it as guaranteed DLP enforcement.
