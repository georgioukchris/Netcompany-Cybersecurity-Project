# Security Policy — NexGuard

## Principle: NO SCAN — NO SEND

No prompt, file or other content may be sent to an external AI provider unless the required security check has completed successfully. Every failure blocks the send:

- the scanner is unreachable or busy (503);
- the extension is not enrolled or its credential was revoked;
- a file cannot be fully inspected;
- the audit event cannot be written;
- pseudonymisation does not hide every value.

Priorities, in order: privacy, security, reliability, performance, user experience.

## Reporting a vulnerability

Do not open a public issue. Email the maintainers privately (repository owners `georgioukchris`, `mike123404`) with steps to reproduce, using synthetic data only. We aim to acknowledge reports within 3 working days.

## Architecture and controls

| Layer | Control | Where |
|---|---|---|
| Detection | Normalisation: invisible/format characters removed, look-alike letters mapped to Latin, every character mapped back to the original text. Multi-view linear-time detectors: cased, Latin, joined lines, reversed, digit runs with Luhn / ΑΦΜ / ΑΜΚΑ checks, IBAN mod-97, decoding of base64, hex, URL percent-encoding and HTML character references (`ENCODED_BLOB_DECODERS`). Obfuscation signal. Prompt injection: weighted signals with a threshold (instruction override, system-prompt extraction, chat-template markers, persona / jailbreak, hidden comments, instructions addressed to the AI inside documents, exfiltration links, encoded instructions; English, Greek, greeklish), reported by signal name. | `backend/dlp/` (`scanner.py`, `normalise.py`, `detectors.py`, `validators.py`, `encodings.py`, `injection.py`) |
| Smart BLOCK | Safe rewrite: blocked values replaced with irreversible placeholders, the result re-scanned and offered only if not BLOCK; never auto-sent, never logged. | `backend/dlp/safe_rewrite.py` |
| Policy | One central matrix (BLOCK > WARN > REDACT > ALLOW). Unknown types map to WARN; uninspectable files map to BLOCK. | `backend/dlp/policy.py` |
| Files | Real-type detection; text extraction in an isolated `python -I` worker with CPU, memory and time limits; OCR (Tesseract); zip-bomb, XXE / DTD and JSON-depth limits; 10 MB / 100k-character ceilings. Office files: every XML part that can hold text is read (comments, custom XML / properties, sheet names, charts, masters); a package with an embedded object or macro project is uninspectable and blocked. | `backend/dlp/file_scan.py` |
| Pseudonymisation | Reversible tokens (`[AFM_001]`). For the gateway chat, the vault lives in request memory. For the extension, it lives in the background worker's memory / `storage.session` (trusted contexts). Real values are never written into the AI site's page. | `backend/dlp/pseudonymizer.py`, `browser-extension/*/background.js` |
| Identity | Users: scrypt hashes, hashed session tokens, HttpOnly + SameSite cookies, CSRF Origin check, TOTP second step (required for admins by default; single-use codes; secrets AES-GCM-encrypted at rest; hashed recovery codes; admin reset); admin sessions bound to MFA, 30-minute idle limit, 8-hour maximum; lockout per account + IP; self-service password change and e-mail reset (no account discovery). Extensions: per-install credential from a one-time enrolment code; SHA-256 storage; 30-day expiry; automatic rotation; reuse detection that revokes the install; admin revocation. | `backend/identity/auth.py`, `backend/identity/credentials.py`, `backend/identity/access.py`, `backend/identity/installs.py` |
| Authorisation | All scan endpoints require a session or an enrolled install. Admin endpoints require an admin session. The static `ADMIN_API_TOKEN` is read-only (GET), must expire within 90 days and every use is logged. Session cookie `__Host-` prefixed on HTTPS. `/.well-known/security.txt` when `SECURITY_CONTACT` is set. | `backend/main.py` |
| Abuse resistance | 413 body limits (2 MB, 15 MB for files); per-client token buckets (429); concurrency gates (503); hard scan ceiling; Host allow-list (DNS rebinding); login throttle per account and per IP, with `X-Forwarded-For` trusted only from `FORWARDED_ALLOW_IPS`. | `backend/core/limits.py`, `backend/main.py` |
| Secure defaults | Start-up refuses empty, short, placeholder or legacy secrets, DEBUG on HTTPS and an unsafe `DATA_RETENTION_DAYS`. `NEXGUARD_ENV=production` also requires `SIGNING_KEY` and an https `PUBLIC_BASE_URL` and forbids `DEBUG` / unlimited file workers. No demo or weak accounts; no default password anywhere. OpenAPI docs off. | `backend/core/config_check.py` |
| Secrets bootstrap | `docker compose up` generates missing secrets (256-bit random) as files in a private volume; each file is `0400` and owned by the one account that needs it (PostgreSQL reads only the owner password, the API never sees it); values never printed; `.env` values win; production mode generates nothing. | `backend/bootstrap_secrets.py`, `backend/core/runtime_secrets.py`, `docker-compose.yml` |
| Logging | Structured JSON security events with metadata only, classified with ECS fields (`observability/event_catalog.py`). Prompt, text, value, secret, token, mapping and file-name fields are dropped. Incidents store types and counts plus the decision receipt and policy version. Prometheus `/metrics` (counts only, bearer token). | `backend/observability/security_log.py`, `backend/observability/metrics.py` |
| Audit integrity | Append-only hash-chained ledger of accountable actions (accounts, installs, policy, incident handling), written in the same transaction as the change; people as HMAC pseudonyms; Ed25519-signed checkpoints copied to the SIEM; the app role cannot update or delete it; `python -m ledger verify`. | `backend/observability/ledger.py`, `database/app_role.sql` |
| Verdict integrity | With `SIGNING_KEY`, every scan verdict (install, nonce, text hash, action, policy version, 60 s expiry) and the extension policy (monotonic sequence) are Ed25519-signed; the extension pins the key and fails closed on a missing, wrong, expired, replayed or older answer. | `backend/identity/signing.py`, `browser-extension/src/background.js` |
| Policy change control | Versioned rules: draft → what-if simulation → canary teams → active, one-click rollback; floors (credentials, cards, uninspectable files) cannot be lowered by any version. | `backend/dlp/policy_versions.py`, `backend/dlp/datatypes.py` |
| Detection & response | Real-time alerts (webhook / e-mail) for honeytoken leaks and CRITICAL incidents, metadata only, deduplicated, rate-limited and retried; every security event optionally copied to a SIEM over syslog; incident queue searchable server-side with a formula-safe CSV export. | `backend/observability/alerts.py`, `backend/api/routes_admin.py` |
| Database | The API uses a rows-only role (no DDL, no roles, no server files / programs); the owner is used only by the `migrate` service and backups; the API refuses to start if it can see the owner password. | `database/app_role.sql`, `docker-compose.yml`, `backend/core/config_check.py` |
| Personal data (GDPR) | Per-user JSON export (admin, and self-service); deletion replaces the e-mail with an anonymous label in every table (`auth.EMAIL_COLUMNS`, checked by a test against the schema); incidents are metadata only. | `backend/identity/auth.py`, `backend/api/routes_users.py` |
| Data retention | Event and audit records older than `DATA_RETENTION_DAYS` (default 365) are deleted at start-up and daily with fixed, parameterised statements. Backups (`make backup`) are AES-256 encrypted (PBKDF2) with a checksum, git-ignored and owner-readable only; the data-encryption key is not in them. | `backend/core/retention.py`, `Makefile` |
| Browser | Strict CSP for dashboards and extension pages; escaped rendering; extension messages accepted only from this extension; value-revealing messages only from extension pages. | `frontend/`, `browser-extension/` |
| Markup in the dashboards | Built only with the `html` tagged template of `/assets/app.js` (every value escaped automatically) and written only by `setHtml()` through the Trusted Types policy `nexguard-html`; the CSP (`require-trusted-types-for 'script'`) makes the browser refuse any other HTML sink. The extension builds DOM nodes only. A test fails on any other `innerHTML` / `insertAdjacentHTML`. | `frontend/shared/app.js`, `backend/main.py` (DASHBOARD_CSP) |
| Compliance Center | Per-tenant isolation (every query by tenant, other tenants answer 404), six roles with a permission map, MFA required, same-origin writes, rate limit; four-eyes for VERIFIED, legal decisions, evidence verification and employee investigations; versioned evidence hash chain anchored in the ledger; history tables the API role cannot rewrite; personal register fields encrypted and masked by role; prohibited employee-monitoring purposes rejected; CSV-injection guard; reports under their own CSP. Never claims compliance or certification. | `backend/compliance/`, `backend/api/compliance/`, [`docs/compliance.md`](docs/compliance.md) |
| Container | Non-root user, read-only root filesystem, `cap_drop: ALL`, `no-new-privileges`, memory / CPU / PID limits, rotated logs, readiness healthcheck (`/health/ready`), API bound to 127.0.0.1; PostgreSQL only on an internal network (no route out, unreachable from the optional Caddy front, no published port). HSTS on HTTPS deployments. AI calls time-limited and concurrency-capped. | `Dockerfile`, `docker-compose.yml` |
| Supply chain | Every Python package pinned to an exact version and hash (`requirements.txt`, generated from `requirements.in` by the `lock` workflow; installed with `--require-hashes`); secure minimum versions; GitHub Actions and the trivy image pinned; Dependabot for actions, images and pip; CI with `pip-audit`, `bandit`, `gitleaks`, `trivy`, coverage and the security test suite. | `backend/requirements.in` + `requirements.txt`, `.github/workflows/security.yml`, `.github/workflows/lock.yml` |

## Dependency notes

- `pypdf>=6.21.2`: a series of 2026 denial-of-service CVEs in PDF parsing were fixed up to 6.21.2. Parsing also runs in the isolated worker.
- `starlette>=0.49.1`: CVE-2025-62727 (Range header DoS in `StaticFiles`).
- `defusedxml` is used for every XML part (OOXML, XML files).
- A hashed lock file must be generated on a networked machine (see `docs/security/REMEDIATION_PLAN.md`).

## Secrets

- Never commit `.env`. `.env.example` holds empty placeholders only.
- With Docker Compose the secrets are generated by the `bootstrap` service into the `nexguard_secrets` volume
  (development) or must be supplied explicitly (`NEXGUARD_ENV=production`). Back the volume up separately from the
  database (`make backup-secrets`); never `docker compose down -v`.
- By hand: `python -c "import secrets; print(secrets.token_urlsafe(32))"`.
- **Leaked key:** commit `deffa41` published a Google/Gemini API key in `.env.example`. It has been removed from the file, but **it remains in git history until purged and must be revoked by the key owner.**

## Known limitations (read before production use)

1. **The browser extension is not a network enforcement boundary.** Prompt Guard cannot be switched off from the extension, but a user can uninstall the extension, use another browser, profile or device, or a native AI app. Real enforcement needs a force-installed extension through enterprise policy plus egress controls (SWG/CASB) that allow AI domains only from managed browsers.
2. **Pattern-based detection is not exhaustive.** Paraphrased, translated or creatively encoded data (ROT13 of keys, reversed or letter-spaced numbers, custom ciphers, data spread over many prompts) can still pass; base64, hex, URL and HTML-entity encodings of credentials and card / account numbers are decoded since the December 2026 audit. Pictures inside Office documents and inside PDFs that also have a text layer are not OCR'd. `tests/regression/data/evasion_baseline.json` records, per data type and evasion technique, the measured detection rate (it may only go up); known gaps today: most values split over two lines (except e-mail, URI, IBAN, card), digits written one by one for ID-card and phone numbers, look-alike letters in account numbers. Image OCR depends on image quality and on the installed Tesseract languages.
3. **Guarded sites:** ChatGPT, Gemini and Claude have site-specific selectors. Copilot, Perplexity, DeepSeek and Mistral use the generic composer/send detection (best effort, not verified on the live sites). Any other AI site is not covered. **Detection follows DOM heuristics on third-party sites.** Sites change their markup. Edit-and-resend, regenerate, voice and connectors must be checked after every site update.
4. **No in-page de-anonymisation.** AI answers show pseudonyms on the AI site. Real values are visible only in the extension's Restore view. This is a deliberate privacy-over-convenience choice.
5. **Shared state.** With `STATE_BACKEND=memory` rate limits, login throttling, pending MFA sign-ins, Safe Redirect hand-offs and queued alerts live in one process and are lost on restart. Several workers or replicas need `STATE_BACKEND=postgres` (enforced at start-up for `WEB_CONCURRENCY>1`).
6. **WARN relies on the user.** Confirmation is not proof that disclosure is acceptable.
7. **Signing key pinning is trust-on-first-use** for builds downloaded from an HTTP (development) server: the key is pinned from the enrolment answer. Builds for an HTTPS server carry the key in the package (`make package SERVER=https://…`).
8. Not certified (ISO 27001, SOC 2, Common Criteria). No formal penetration test has been performed on a production deployment.
9. **The Compliance Center is an organising tool, not legal advice or certification.** Its requirement catalogues are drafts until reviewed in the app by a lawyer or the DPO; it cannot tell whether the organisation actually complies, only what people recorded and what evidence was verified. Details: [`docs/compliance.md`](docs/compliance.md) → *Known limitations*.
