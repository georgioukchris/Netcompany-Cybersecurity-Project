# Remediation Plan — NexGuard (v2.0 hardening)

Status as of 2026-11-29, branch `security-hardening` (base: commit `deffa41`).
Legend: ✅ fixed and verified by executed tests · 🟡 partially fixed / residual risk · ⏳ remaining · 👤 needs human action.
Finding IDs refer to the audit (`COMPLETE_VULNERABILITY_REGISTER.md`).

## Critical

- [ ] 👤 **NG-01: live Gemini API key in `.env.example` (commit `deffa41`).**
  - [x] ✅ Key removed from `.env.example`; the working tree contains no key (checked with `grep` over every file).
  - [ ] 👤 **Revoke / rotate the key** in Google AI Studio / Cloud Console. Only the account owner can do this; it has **not** been done by this work. Check the key's usage and billing for abuse since 2026-11-20.
  - [ ] 👤 Purge it from git history (`git filter-repo --replace-text`), force-push, and have collaborators re-clone. Until then the key stays visible in the public history.
  - [x] ✅ CI secret scanning on the full history (`gitleaks`, `.github/workflows/security.yml`).
  - [ ] 👤 Turn on GitHub secret scanning and push protection in the repository settings.

## High

- [x] ✅ **NG-02: ReDoS / CPU exhaustion.**
  - The 5 whole-line regexes are now keyword search plus line expansion.
  - The password heuristic is now linear plus a validator. The email, amount and base64 patterns are bounded and possessive. Span overlap checks are O(n log n).
  - Measured: 20 KB takes 0.27 s (was 103 s), 100 KB takes 1.46 s. The worst of 135 adversarial shapes takes 0.113 s.
  - Added: a hard scan ceiling, a 50k-character per-request cap (413), and 8 concurrent text scans / 2 file scans (503 beyond that).
- [x] 🟡 **NG-03: detection evasion.**
  - Fixed:
    - Normalisation drops every `Cf`/`Mn`/`Me` character and maps look-alike characters to Latin, with the mapping back to the original text kept.
    - A digit-run view (Luhn / ΑΦΜ / ΑΜΚΑ checks) catches cards and IDs written with any separator.
    - A joined view catches keys split over lines or string literals; a reversed view catches reversed keys.
    - Base64 blobs are decoded and scanned. IBANs are validated with mod-97.
    - Added the `AQ.` key format, credential pairs, and an `OBFUSCATED_TEXT` signal (WARN).
  - Verified: 114 detection tests, of which 48 fail on the original code.
  - Residual: paraphrased or translated data, other encodings (hex, ROT13, custom ciphers), and data spread over several prompts. Pattern-based DLP cannot catch everything.
- [x] ✅ **NG-04: non-PDF attachments uninspected.**
  - Every attachment is now held: file picker, drag and drop, and paste (including screenshots).
  - The real type is detected from the content, and a name/content mismatch is blocked.
  - Extraction covers PDF (scans via OCR), DOCX, XLSX, PPTX, XLS, CSV, TXT, JSON, XML and PNG/JPEG/WEBP (local OCR).
  - The extraction worker is isolated (CPU, memory and time limits). Zip-bomb, XXE, billion-laughs and JSON-depth protection are in place.
  - Unknown types and legacy `.doc` are blocked and logged.
- [x] ✅ **NG-05: real values written into the AI site's DOM.**
  - The content script no longer restores anything into the page. The vault is never broadcast.
  - Restoring values and reading the vault are allowed only from extension pages (checked by sender). Real values appear only in the extension's own **Restore** view, rendered with `textContent`.
  - `storage.session` is set to trusted contexts only.
  - Verified by the Node tests (background worker) and the static tests.
- [x] 🟡 **NG-06: client-side, opt-in enforcement.**
  - Fixed:
    - Prompt Guard is mandatory, with no switch. The server policy (`/api/extension/policy`) is the source of truth.
    - `chrome.storage.managed` support allows zero-touch enrolment and locks the backend URL.
    - Every scan and upload requires an enrolled credential. Without it, or without the backend, nothing is sent.
    - Each install's heartbeat is recorded, and every policy change is written to `security_policy_audit`.
  - Residual (architecture): a user who uninstalls the extension, uses another browser, profile or device, or a native app, is not covered. See *Human actions* (force-install policy and egress control).
- [x] ✅ **NG-07: insecure defaults.**
  - Removed: `test/test`, `DEMO_ALLOW_WEAK_PASSWORD`, `change_this_admin_token`, `my_token`, and the default DB password in code.
  - The server refuses to start with weak, placeholder or legacy secrets.
  - Passwords need 12+ characters, mixed case and a digit; common passwords are rejected. A weak-password account is never promoted to admin.

## Medium

- [x] ✅ **NG-08: context-split leak in `/api/chat`.** Entities from the joined scan are mapped back to each message, and a check after pseudonymisation blocks the send if any value is still visible. Verified at the scanner level and through the real `chat()` endpoint.
- [x] ✅ **NG-09: unauthenticated `/api/scan`.** It now requires a session or an extension credential. The identity comes from those, never from the body. The endpoint is rate-limited.
- [x] ✅ **NG-10: shared static extension token.**
  - Each install gets its own credential from a one-time enrolment code (24 h).
  - Only SHA-256 hashes are stored. Credentials expire after 30 days and rotate automatically.
  - Reusing a rotated-away secret revokes the install. Admins can revoke from the dashboard.
  - The team is bound on the server.
- [x] ✅ **NG-11: static admin token.** It is now read-only (GET only), so every write needs a named admin session. The dashboard keeps it in `sessionStorage`, not `localStorage`.
- [x] ✅ **NG-12: image-only PDFs leave unlogged.** These are now OCR'd. Files with no text at all go to WARN and are recorded; files that cannot be inspected are BLOCKed and recorded.
- [x] ✅ **NG-13: DNS rebinding / CSP.** Added `TrustedHostMiddleware` (`ALLOWED_HOSTS`) and set CSP `connect-src 'self'`. This is verified by code review only; there was no HTTP test.
- [x] 🟡 **NG-14: supply chain.**
  - Done: secure minimum versions (`pypdf>=6.21.2`, `starlette>=0.49.1`), `defusedxml`; non-root container, read-only root filesystem, `cap_drop: ALL`, `no-new-privileges`, `.dockerignore`, healthcheck; CI with `pip-audit`, `bandit`, `gitleaks`, `trivy`.
  - Remaining 👤: a hashed lock file and digest-pinned images. Both need network access (see below).
- [x] 🟡 **NG-15: alternative send paths.** Ctrl/⌘+Enter and form `submit` are now guarded. Still to verify 👤 on the live sites: edit-and-resend, regenerate, voice mode, connectors (Drive and others).

## Low / Informational

- [x] 🟡 **NG-16: login throttling.** Failed and successful logins and throttling are now logged in structured form. Remaining ⏳: the limiter state is still in memory per process; move it to the database or Redis for multi-worker deployments.
- [x] ✅ **NG-17: dead Google-OAuth helper code.** Removed in v2.1.1, which also removed bandit B310 (`urlopen`).
- [x] ✅ **NG-18:** CORS no longer allows any extension origin.
- [x] ✅ **NG-19:** `DEBUG` cannot be enabled on an HTTPS deployment, and `/docs` is off by default.
- [x] ✅ **NG-20:** extension ZIPs are cached per version.
- [x] 🟡 **NG-21: accuracy.** Added `AQ.` keys and English clinical terms; CSV values are now detected. Remaining ⏳: the unlabelled 9-digit ΑΦΜ detector still has no checksum (kept conservative on purpose). The lower password heuristic (8 characters) may add false positives.
- [x] ✅ **NG-22: tests.** The suite is pytest-runnable and runs in CI on every push (2.7.0: 944 tests, all passing; per-test results in `SECURITY_TEST_RESULTS.md`, generated by CI).
- [x] ✅ **NG-23:** stale duplicate extension files deleted.

## New feature (v2.1)

- [x] ✅ **Smart BLOCK / safe rewrite.**
  - A blocked prompt comes back with a version without the forbidden values. It is re-scanned and offered only if no longer BLOCK, and never sent automatically.
  - Available in the extension dialog, the Secure AI Chat and the policy preview.
  - 22 new tests (unit, API, static).
  - Still to verify 👤: the dialog on the live ChatGPT / Gemini / Claude pages.

## Post-merge review fixes (v2.1.1)

- [x] ✅ **Credential-rotation race.** In-flight requests carrying the old secret revoked the install (false "theft"). There is now a 120 s grace window (`rotated_at`); after it, reuse still revokes.
- [x] ✅ **Replayed-click flag could outlive the replay.** It is now always cleared, so a later real click can never pass unchecked.
- [x] ✅ **Other AI sites neither guarded nor catalogued.** Copilot, Perplexity, DeepSeek and Mistral Le Chat are now covered by the generic guard (best effort, 👤 verify on the live sites) and catalogued as UNAPPROVED in Shadow Radar.
- [x] ✅ **File upload memory.** The size is checked on the encoded length; decoding happens only inside a file slot.
- [x] ✅ **CI findings fixed (no checks relaxed):** Pillow raised to >=13.0.0 (pip-audit: 42 CVEs in 12.x). SQL queries are now literal strings (bandit B608; no SQL is assembled at run time).
- [x] ✅ **Session cookie behind a TLS proxy.** The cookie is also Secure when `PUBLIC_BASE_URL` is https.
- [x] ✅ **CI (gitleaks):** the owner approved allow-listing the synthetic fixtures by path (`.gitleaks.toml`); the full pipeline runs and is green.
- [ ] 👤 **PR #1 still references the pre-purge commits** (including the leaked key). Only GitHub Support can remove them.

## Fixes completed (summary)

- **Scanner:**
  - Unicode-safe normalisation pipeline, linear-time detectors, multi-view detection (cased / latin / joined / reversed / digit-run / base64).
  - Mod-97 IBAN check, obfuscation signal, hard input ceiling.
- **Files:** new `file_scan.py`. It detects the real type, extracts text in an isolated worker, runs OCR, and enforces size, zip and XML limits, failing closed.
- **API:**
  - Authentication on every scan endpoint; per-install credentials (`credentials.py`, `access.py`, `installs.py`).
  - Body-size limit (413), rate limiting (429), concurrency gates (503), Host allow-list, read-only admin token.
  - Structured security log (`security_log.py`), start-up config validation (`config_check.py`), DB tables for installs, enrolment codes and the policy audit.
- **Extension:**
  - Mandatory guard; enrolment UI; all files inspected; Ctrl/⌘+Enter and form-submit guard.
  - No in-page restore; page-only vault access; Restore popup; managed-storage schema; strict extension CSP.
- **Dashboard:** "Browser extensions" panel (enrolment codes, installs, revoke, policy audit).
- **Ops:** hardened Dockerfile and compose, CI security workflow, clean `.env.example`, updated README and SECURITY.md.

## Remaining fixes (engineering)

1. Throttling state shared across workers (DB / Redis) — NG-16.
3. Decide on a checksum for the unlabelled ΑΦΜ detector; tune the password heuristic with real false-positive data — NG-21.
4. Optional semantic / NER layer for unlabelled names, health and contract text.
5. ~~Incident retention and deletion policy (GDPR Art. 5(1)(e)).~~ Done: `DATA_RETENTION_DAYS` (default 365), purged at start-up and daily (`backend/core/retention.py`).
6. Separate analyst and admin roles; four-eyes review for resolving CRITICAL incidents.

## Human actions required 👤

1. **Revoke the leaked Gemini key now** (account owner), then purge it from git history and force-push.
2. Turn on GitHub **secret scanning + push protection**.
3. ~~Merge this branch.~~ Done: the work is on `main`.
4. ~~Run CI.~~ Done: it runs on every push (real FastAPI and PostgreSQL, `pip-audit`, `bandit`, `gitleaks`, `trivy`) and is green.
5. On a networked machine:
   - generate a hashed lock file: `pip-compile --generate-hashes -o backend/requirements.lock backend/requirements.txt`, then install it with `--require-hashes`;
   - pin `python:3.12-slim` and `postgres:16` by digest.
6. **Update existing `.env` files:**
   - remove `SHADOW_INGEST_TOKEN`, `DEMO_ALLOW_WEAK_PASSWORD` and any `test`/`change_this…` values (otherwise the server refuses to start);
   - set a 32+ character `POSTGRES_PASSWORD`;
   - enrol every extension again with a one-time code.
7. **End-to-end test on the real sites** (ChatGPT, Gemini, Claude): send, Enter, Ctrl/⌘+Enter, edit-and-resend, regenerate, voice, file picker / drag and drop / paste for every file type, and the Restore view.
8. Deploy **enterprise browser policy**:
   - force-install the extension (Chrome `ExtensionInstallForcelist` / Firefox `policies.json`);
   - push `apiBase` and `enrollmentCode` through managed storage;
   - block unmanaged browsers and native AI apps with network egress controls (SWG/CASB).
9. Production: HTTPS reverse proxy, `COOKIE_SECURE=true`, `PUBLIC_BASE_URL`, `ALLOWED_HOSTS`, `FORWARDED_ALLOW_IPS` = the proxy's address; keep `DEBUG=false`; schedule `make backup` and keep the dumps encrypted off the server.
10. Verify the schema upgrade on a copy of the existing PostgreSQL volume. CI applies `init.sql` twice to a fresh PostgreSQL 16 (idempotency); an upgrade of an old production volume is still untested.
