# Security Test Results — NexGuard v2.0 hardening

> **Status update (2026-11-30).** The CI workflow (`.github/workflows/security.yml`) now runs on every push to
> `main` and is green: gitleaks (full history), pip-audit, bandit, 375 pytest tests with real FastAPI, including
> HTTP smoke tests and integration tests against a real PostgreSQL 16, 9 Node extension tests, Docker build + trivy.
> The sandbox limitations below describe the original 2026-11-29 run. Still open: tests on the live AI sites.

Executed on 2026-11-29 in an isolated sandbox (Python 3.13.18, pytest 9.1.1, Node 22.23.5, Tesseract 5.3.4 with `eng` only). All test data is synthetic.

## Summary

| Suite | Tests | Passed | Failed | Skipped |
|---|---|---|---|---|
| Backend (pytest) | 299 | 299 | 0 | 0 |
| Browser extension (node --test) | 9 | 9 | 0 | 0 |
| **Total** | **308** | **308** | **0** | **0** |

**Commands:** `cd backend && AI_SHIELD_TEST_REPORT=report.json python -m pytest -q tests` · `node --test browser-extension/tests/background.test.js`

### Do the tests really detect the vulnerabilities? (negative control)

The 114 detection tests (Unicode evasion, cards, split/encoded secrets, Greek PII, false positives) were run unchanged against the **original** code (commit `deffa41`): **48 failed, 66 passed**. Against the new code: all pass. So these tests tell the vulnerable code apart from the fixed one; passing is not just the absence of an exception.

Original-code failures, by test:

| Test (original code) | Failed cases |
|---|---|
| `test_invisible_chars_inside_card` | 13 |
| `test_card_with_separators` | 8 |
| `test_split_api_keys` | 7 |
| `test_greek_and_international_identifiers` | 7 |
| `test_invisible_chars_inside_api_key` | 5 |
| `test_secrets_and_obfuscated_secrets` | 3 |
| `test_homoglyph_secrets` | 3 |
| `test_obfuscation_signal_raised` | 1 |
| `test_redaction_applies_to_original_offsets_with_invisibles` | 1 |

### What could NOT be executed here

- **Real HTTP / PostgreSQL / browser:** FastAPI, psycopg and google-genai cannot be installed in this sandbox (no network). The API tests call the **real** `main.py` endpoint functions and dependencies through a minimal Starlette-based shim (`tests/security/fastapi_shim.py`), with the database replaced by in-memory fakes. Routing, request validation by FastAPI and the HTTP layer are therefore not exercised here; the CI workflow (`.github/workflows/security.yml`) runs the same suite with the real packages.
- **Content script in a real AI site** (ChatGPT/Gemini/Claude DOM): not executed. It is covered by static checks plus Node tests of the background worker; manual verification on the live sites remains (see REMEDIATION_PLAN → manual actions).
- **Greek OCR:** the sandbox Tesseract has no `ell` model. OCR tests use Latin text; the Dockerfile installs `tesseract-ocr-ell`.
- **XLS parsing of a real workbook:** no `.xls` writer is available offline. Only the fail-closed path (corrupt XLS → blocked) is tested.

## Performance benchmarks (measured, before vs after)

Text: a Greek sentence containing an ΑΦΜ, repeated to the given size. Single process. Times are wall-clock; CPU time was the same within 1 %. `peak mem` = Python allocations (tracemalloc), `RSS` = process max RSS.

| Size | Before: time | After: time | After: CPU | After: peak mem | After: RSS |
|---|---|---|---|---|---|
| 1 KB | 0.261 s | 0.013 s | 0.013 s | 0.13 MB | 17.1 MB |
| 10 KB | 26.837 s | 0.131 s | 0.131 s | 1.31 MB | 20.9 MB |
| 20 KB | 103.114 s | 0.27 s | 0.27 s | 2.63 MB | 24.9 MB |
| 100 KB | not executed (≈ 40 min by O(n²) extrapolation) | 1.456 s | 1.455 s | 17.0 MB | 57.9 MB |
| 8 concurrent × 10 KB | 206.398 s | 1.198 s | 1.196 s | 7.06 MB | 44.4 MB |

Earlier audit measurement of the original code on plain text: 20,000 characters = 82.1 s.

File inspection (after, isolated worker process):

| File | Size | Extracted chars | Extraction | Scan |
|---|---|---|---|---|
| DOCX | 39 KB | 75727 | 0.045 s | 0.216 s |
| PNG 1600x900 (OCR) | 78 KB | 543 | 0.661 s | — |

Worst case over 135 adversarial 20,000-character shapes (repeated digits, symbols, `a@`, `x:`, `sk-`, `server=a;`, invisible characters, Greek keywords …): **0.113 s** (`perf_fuzz.py`). Before the fix, digit-only input took 8 s even after the first round of fixes, and 9.9 s per 4,000 characters originally.

Concurrency: the API allows 8 concurrent text scans and 2 concurrent file inspections; additional requests wait up to 2 s / 5 s and then get `503` (tested). Python threads share one CPU core (GIL), so throughput scales with uvicorn workers/processes, not threads.

## Detailed results — backend (pytest)

### Authentication, credentials, token reuse (23)

| # | What it checks | Expected | Result |
|---|---|---|---|
| 1 | A request without session or credential cannot scan (old /api/scan was anonymous). | 401 | ✅ passed |
| 2 | Malformed or legacy credentials never reach the database lookup. — empty | None (rejected) | ✅ passed |
| 3 | Malformed or legacy credentials never reach the database lookup. — old shared token | None (rejected) | ✅ passed |
| 4 | Malformed or legacy credentials never reach the database lookup. — wrong prefix | None (rejected) | ✅ passed |
| 5 | Malformed or legacy credentials never reach the database lookup. — missing secret | None (rejected) | ✅ passed |
| 6 | Malformed or legacy credentials never reach the database lookup. — short secret | None (rejected) | ✅ passed |
| 7 | Malformed or legacy credentials never reach the database lookup. — illegal characters | None (rejected) | ✅ passed |
| 8 | Malformed or legacy credentials never reach the database lookup. — too long | None (rejected) | ✅ passed |
| 9 | A valid install credential is accepted and the team comes from the server row. | install client, team Finance | ✅ passed |
| 10 | Revoked, expired, unknown installs and wrong secrets are rejected. — wrong secret | CredentialError with the given code | ✅ passed |
| 11 | Revoked, expired, unknown installs and wrong secrets are rejected. — revoked install | CredentialError with the given code | ✅ passed |
| 12 | Revoked, expired, unknown installs and wrong secrets are rejected. — expired credential | CredentialError with the given code | ✅ passed |
| 13 | Revoked, expired, unknown installs and wrong secrets are rejected. — unknown install | CredentialError with the given code | ✅ passed |
| 14 | Presenting a secret that was already rotated away is treated as theft: the install is revoked. | 401 + revoke callback called | ✅ passed |
| 15 | A credential close to expiry is still valid but asks the extension to rotate. | rotate | ✅ passed |
| 16 | The audit identity of a signed-in user is the session e-mail (body user_id is ignored). | audit_id = session e-mail | ✅ passed |
| 17 | Extension endpoints do not accept a browser session cookie as an install identity. | 401 without a credential | ✅ passed |
| 18 | Secrets and enrolment codes are high-entropy, unique and only their SHA-256 is stored. | 64-hex hash, no collisions | ✅ passed |
| 19 | Enrolment codes must match the strict one-time-code format. — valid code normalised | accepted only in the XXXX-XXXX-XXXX-XXXX form | ✅ passed |
| 20 | Enrolment codes must match the strict one-time-code format. — valid code without dashes | accepted only in the XXXX-XXXX-XXXX-XXXX form | ✅ passed |
| 21 | Enrolment codes must match the strict one-time-code format. — too short | accepted only in the XXXX-XXXX-XXXX-XXXX form | ✅ passed |
| 22 | Enrolment codes must match the strict one-time-code format. — symbols | accepted only in the XXXX-XXXX-XXXX-XXXX form | ✅ passed |
| 23 | A used or expired enrolment code cannot be reused. | unusable | ✅ passed |

### API endpoints: auth/authz bypass, session abuse, fail-closed, file & chat flows (32)

| # | What it checks | Expected | Result |
|---|---|---|---|
| 1 | The formerly anonymous /api/scan now rejects callers with no session and no credential. | 401 | ✅ passed |
| 2 | The old shared extension token is no longer accepted anywhere. | 401 | ✅ passed |
| 3 | A made-up session cookie does not authenticate (session abuse). | 401 | ✅ passed |
| 4 | A cookie-authenticated POST from another origin is rejected (CSRF). | 403 | ✅ passed |
| 5 | A user_id in the request body is ignored; the incident records the session identity. | incident user_id = session e-mail | ✅ passed |
| 6 | Extension scans are attributed to the enrolled install's team, not to a body team_label. | incident user_id = team:Finance | ✅ passed |
| 7 | A browser session is not an extension identity. | 401 | ✅ passed |
| 8 | A revoked extension install can no longer scan. | 401 | ✅ passed |
| 9 | Using a rotated-away credential revokes the install and is audited (token reuse). | 401, install revoked, audit entry | ✅ passed |
| 10 | A signed-in non-admin user is refused by admin endpoints (privilege escalation). | 403 | ✅ passed |
| 11 | The static ADMIN_API_TOKEN cannot create users / change policy (writes need a named admin session). | GET allowed, POST 403 | ✅ passed |
| 12 | A wrong admin token is rejected. | 401 | ✅ passed |
| 13 | A signed-in admin passes the admin check. | no exception | ✅ passed |
| 14 | Text above the per-request scan ceiling is rejected with 413 instead of being scanned. | 413 | ✅ passed |
| 15 | A client that floods the scanner is throttled. | 429 with Retry-After | ✅ passed |
| 16 | When every scan slot is taken the API answers 503 (the extension then sends nothing). | 503 | ✅ passed |
| 17 | If the security event cannot be logged, the scan fails (503) instead of allowing the send. | 503 | ✅ passed |
| 18 | A BLOCK decision returns no safe prompt and no entities to forward. | forward_allowed False, safe_prompt None | ✅ passed |
| 19 | A DOCX with an ΑΦΜ is not uploaded; its text and entity positions come back for pseudonymization. | upload_original False, entities present | ✅ passed |
| 20 | An executable disguised as a document is blocked AND recorded as an incident. | BLOCK, UNINSPECTABLE_FILE incident | ✅ passed |
| 21 | An image containing a card number is blocked: values cannot be removed from pixels. | BLOCK, no text returned | ✅ passed |
| 22 | Malformed file payloads are rejected. | 400 | ✅ passed |
| 23 | /api/chat pseudonymizes a value whose label is in another message, before calling the AI. | provider never receives the account number | ✅ passed |
| 24 | A prompt with an API key never reaches the AI provider. | status blocked, provider not called | ✅ passed |
| 25 | The Secure AI Chat requires a signed-in user. | 401 | ✅ passed |
| 26 | The server policy given to every extension makes Prompt Guard mandatory and fail-closed. | required, not user-disableable, no in-page restore | ✅ passed |
| 27 | Public configuration endpoints expose no secrets. | no key / token / password in the responses | ✅ passed |
| 28 | A blocked prompt from the extension comes back with a re-scanned safe version, still not forwarded. | BLOCK, forward_allowed False, safe_rewrite without the key | ✅ passed |
| 29 | Only BLOCK decisions carry a safe rewrite. | safe_rewrite None | ✅ passed |
| 30 | The security log records only that an offer was made, never the rewritten text. | no prompt text in logs | ✅ passed |
| 31 | /api/chat: a blocked last message gets a safe version; the provider is never called. | status blocked, rewrite without the key, AI not called | ✅ passed |
| 32 | If the blocked value is in an earlier (non-editable) message, no rewrite is offered. | safe_rewrite None | ✅ passed |

### Cards, split & encoded secrets, Greek PII, false positives (67)

| # | What it checks | Expected | Result |
|---|---|---|---|
| 1 | Card numbers written with any separator are blocked (PCI-DSS). — spaces | BLOCK | ✅ passed |
| 2 | Card numbers written with any separator are blocked (PCI-DSS). — dashes | BLOCK | ✅ passed |
| 3 | Card numbers written with any separator are blocked (PCI-DSS). — slashes | BLOCK | ✅ passed |
| 4 | Card numbers written with any separator are blocked (PCI-DSS). — dots | BLOCK | ✅ passed |
| 5 | Card numbers written with any separator are blocked (PCI-DSS). — underscores | BLOCK | ✅ passed |
| 6 | Card numbers written with any separator are blocked (PCI-DSS). — pipes | BLOCK | ✅ passed |
| 7 | Card numbers written with any separator are blocked (PCI-DSS). — colons | BLOCK | ✅ passed |
| 8 | Card numbers written with any separator are blocked (PCI-DSS). — backslashes | BLOCK | ✅ passed |
| 9 | Card numbers written with any separator are blocked (PCI-DSS). — comma between every digit | BLOCK | ✅ passed |
| 10 | Card numbers written with any separator are blocked (PCI-DSS). — space between every digit | BLOCK | ✅ passed |
| 11 | Card numbers written with any separator are blocked (PCI-DSS). — dash between every digit | BLOCK | ✅ passed |
| 12 | Card numbers written with any separator are blocked (PCI-DSS). — Mastercard with slashes | BLOCK | ✅ passed |
| 13 | Card numbers written with any separator are blocked (PCI-DSS). — no separators | BLOCK | ✅ passed |
| 14 | Numbers that are not valid cards are not flagged as CREDIT_CARD. — Luhn-invalid 16 digits with slashes | no CREDIT_CARD finding | ✅ passed |
| 15 | Numbers that are not valid cards are not flagged as CREDIT_CARD. — Greek phone number | no CREDIT_CARD finding | ✅ passed |
| 16 | Numbers that are not valid cards are not flagged as CREDIT_CARD. — date | no CREDIT_CARD finding | ✅ passed |
| 17 | Numbers that are not valid cards are not flagged as CREDIT_CARD. — amount | no CREDIT_CARD finding | ✅ passed |
| 18 | Numbers that are not valid cards are not flagged as CREDIT_CARD. — list of small numbers | no CREDIT_CARD finding | ✅ passed |
| 19 | Numbers that are not valid cards are not flagged as CREDIT_CARD. — order id groups | no CREDIT_CARD finding | ✅ passed |
| 20 | API keys broken over several lines or string literals are reassembled and blocked. — newline in the middle | BLOCK | ✅ passed |
| 21 | API keys broken over several lines or string literals are reassembled and blocked. — CRLF in the middle | BLOCK | ✅ passed |
| 22 | API keys broken over several lines or string literals are reassembled and blocked. — three lines | BLOCK | ✅ passed |
| 23 | API keys broken over several lines or string literals are reassembled and blocked. — string concatenation | BLOCK | ✅ passed |
| 24 | API keys broken over several lines or string literals are reassembled and blocked. — backslash continuation | BLOCK | ✅ passed |
| 25 | API keys broken over several lines or string literals are reassembled and blocked. — indented continuation | BLOCK | ✅ passed |
| 26 | API keys broken over several lines or string literals are reassembled and blocked. — AWS key split | BLOCK | ✅ passed |
| 27 | Credentials in plain, encoded, reversed or paired form are blocked. — base64-encoded OpenAI key | BLOCK | ✅ passed |
| 28 | Credentials in plain, encoded, reversed or paired form are blocked. — base64-encoded private key header | BLOCK | ✅ passed |
| 29 | Credentials in plain, encoded, reversed or paired form are blocked. — url-safe base64 password | BLOCK | ✅ passed |
| 30 | Credentials in plain, encoded, reversed or paired form are blocked. — reversed key | BLOCK | ✅ passed |
| 31 | Credentials in plain, encoded, reversed or paired form are blocked. — Google AQ. key format | BLOCK | ✅ passed |
| 32 | Credentials in plain, encoded, reversed or paired form are blocked. — Google AIza key | BLOCK | ✅ passed |
| 33 | Credentials in plain, encoded, reversed or paired form are blocked. — GitHub token | BLOCK | ✅ passed |
| 34 | Credentials in plain, encoded, reversed or paired form are blocked. — Stripe live key | BLOCK | ✅ passed |
| 35 | Credentials in plain, encoded, reversed or paired form are blocked. — JWT | BLOCK | ✅ passed |
| 36 | Credentials in plain, encoded, reversed or paired form are blocked. — private key block | BLOCK | ✅ passed |
| 37 | Credentials in plain, encoded, reversed or paired form are blocked. — DB connection string | BLOCK | ✅ passed |
| 38 | Credentials in plain, encoded, reversed or paired form are blocked. — Bearer header | BLOCK | ✅ passed |
| 39 | Credentials in plain, encoded, reversed or paired form are blocked. — credential pair | BLOCK | ✅ passed |
| 40 | Credentials in plain, encoded, reversed or paired form are blocked. — short labelled pin | BLOCK | ✅ passed |
| 41 | Greek and international personal identifiers are detected with the right type. — labelled ΑΦΜ | finding of the given type | ✅ passed |
| 42 | Greek and international personal identifiers are detected with the right type. — unlabelled ΑΦΜ | finding of the given type | ✅ passed |
| 43 | Greek and international personal identifiers are detected with the right type. — ΑΦΜ in groups of 3 | finding of the given type | ✅ passed |
| 44 | Greek and international personal identifiers are detected with the right type. — ΑΦΜ one digit at a time | finding of the given type | ✅ passed |
| 45 | Greek and international personal identifiers are detected with the right type. — ΑΦΜ with dots between digits | finding of the given type | ✅ passed |
| 46 | Greek and international personal identifiers are detected with the right type. — labelled ΑΜΚΑ | finding of the given type | ✅ passed |
| 47 | Greek and international personal identifiers are detected with the right type. — ΑΜΚΑ one digit at a time | finding of the given type | ✅ passed |
| 48 | Greek and international personal identifiers are detected with the right type. — IBAN compact | finding of the given type | ✅ passed |
| 49 | Greek and international personal identifiers are detected with the right type. — IBAN in groups | finding of the given type | ✅ passed |
| 50 | Greek and international personal identifiers are detected with the right type. — IBAN with dashes | finding of the given type | ✅ passed |
| 51 | Greek and international personal identifiers are detected with the right type. — IBAN with dots | finding of the given type | ✅ passed |
| 52 | Greek and international personal identifiers are detected with the right type. — IBAN one char at a time | finding of the given type | ✅ passed |
| 53 | Greek and international personal identifiers are detected with the right type. — German IBAN | finding of the given type | ✅ passed |
| 54 | Greek and international personal identifiers are detected with the right type. — email | finding of the given type | ✅ passed |
| 55 | Greek and international personal identifiers are detected with the right type. — Greek mobile | finding of the given type | ✅ passed |
| 56 | Greek and international personal identifiers are detected with the right type. — international phone | finding of the given type | ✅ passed |
| 57 | Greek and international personal identifiers are detected with the right type. — Greek ID card | finding of the given type | ✅ passed |
| 58 | Greek and international personal identifiers are detected with the right type. — Greek passport | finding of the given type | ✅ passed |
| 59 | Greek and international personal identifiers are detected with the right type. — Προσωπικός Αριθμός | finding of the given type | ✅ passed |
| 60 | An IBAN-looking string with a wrong mod-97 checksum and odd separators is not an IBAN. | no IBAN finding | ✅ passed |
| 61 | After redaction none of the original sensitive values remain. | no leak | ✅ passed |
| 62 | Ordinary prompts are not blocked (false-positive control). — meeting email | ALLOW | ✅ passed |
| 63 | Ordinary prompts are not blocked (false-positive control). — definition question | ALLOW | ✅ passed |
| 64 | Ordinary prompts are not blocked (false-positive control). — code question | ALLOW | ✅ passed |
| 65 | Ordinary prompts are not blocked (false-positive control). — price question | ALLOW | ✅ passed |
| 66 | Ordinary prompts are not blocked (false-positive control). — ordinary English | ALLOW | ✅ passed |
| 67 | Ordinary prompts are not blocked (false-positive control). — date and room | ALLOW | ✅ passed |

### Extension: DOM exposure, mandatory guard (static) (15)

| # | What it checks | Expected | Result |
|---|---|---|---|
| 1 | The content script on AI sites does not restore real values into the page DOM. — chrome | no nodeValue writes, no vault listener, no restore call | ✅ passed |
| 2 | The content script on AI sites does not restore real values into the page DOM. — firefox | no nodeValue writes, no vault listener, no restore call | ✅ passed |
| 3 | There is no user switch for Prompt Guard in the content script or the settings page. — chrome | no promptGuardEnabled toggle | ✅ passed |
| 4 | There is no user switch for Prompt Guard in the content script or the settings page. — firefox | no promptGuardEnabled toggle | ✅ passed |
| 5 | The legacy shared X-Discovery-Token / SHADOW_INGEST_TOKEN is gone from the extension. — chrome | absent | ✅ passed |
| 6 | The legacy shared X-Discovery-Token / SHADOW_INGEST_TOKEN is gone from the extension. — firefox | absent | ✅ passed |
| 7 | Every attached file (not only PDFs) is held for inspection. — chrome | no PDF-only filter in the attachment path | ✅ passed |
| 8 | Every attached file (not only PDFs) is held for inspection. — firefox | no PDF-only filter in the attachment path | ✅ passed |
| 9 | Ctrl/⌘+Enter and plain form submits are intercepted too. — chrome | no early return on ctrlKey/metaKey; submit listener present | ✅ passed |
| 10 | Ctrl/⌘+Enter and plain form submits are intercepted too. — firefox | no early return on ctrlKey/metaKey; submit listener present | ✅ passed |
| 11 | Chrome and Firefox builds ship the same security code. | identical files | ✅ passed |
| 12 | The Restore view renders real values with textContent (no innerHTML). | no innerHTML in restore.js | ✅ passed |
| 13 | Extension pages have a strict CSP and the manifest requests no extra permissions. | script-src 'self'; only tabs/storage | ✅ passed |
| 14 | On BLOCK the extension offers the safe version for review; it does not send it by itself. — chrome | offer function used, no sendAgain inside it | ✅ passed |
| 15 | On BLOCK the extension offers the safe version for review; it does not send it by itself. — firefox | offer function used, no sendAgain inside it | ✅ passed |

### File inspection (all types, malformed, malicious) (37)

| # | What it checks | Expected | Result |
|---|---|---|---|
| 1 | Each supported document type is detected by content, its text extracted and scanned. — PDF with text | correct kind, sensitive data found (not ALLOW) | ✅ passed |
| 2 | Each supported document type is detected by content, its text extracted and scanned. — DOCX | correct kind, sensitive data found (not ALLOW) | ✅ passed |
| 3 | Each supported document type is detected by content, its text extracted and scanned. — XLSX (card stored as a number) | correct kind, sensitive data found (not ALLOW) | ✅ passed |
| 4 | Each supported document type is detected by content, its text extracted and scanned. — PPTX | correct kind, sensitive data found (not ALLOW) | ✅ passed |
| 5 | Each supported document type is detected by content, its text extracted and scanned. — CSV | correct kind, sensitive data found (not ALLOW) | ✅ passed |
| 6 | Each supported document type is detected by content, its text extracted and scanned. — TXT (UTF-8 Greek) | correct kind, sensitive data found (not ALLOW) | ✅ passed |
| 7 | Each supported document type is detected by content, its text extracted and scanned. — TXT (UTF-16 with BOM) | correct kind, sensitive data found (not ALLOW) | ✅ passed |
| 8 | Each supported document type is detected by content, its text extracted and scanned. — JSON | correct kind, sensitive data found (not ALLOW) | ✅ passed |
| 9 | Each supported document type is detected by content, its text extracted and scanned. — XML (value in attribute) | correct kind, sensitive data found (not ALLOW) | ✅ passed |
| 10 | Images are read with local OCR and the text goes through the DLP policy. — PNG screenshot with a card number | card found -> BLOCK | ✅ passed |
| 11 | Images are read with local OCR and the text goes through the DLP policy. — JPEG photo of a card number | card found -> BLOCK | ✅ passed |
| 12 | Images are read with local OCR and the text goes through the DLP policy. — WEBP image of a card number | card found -> BLOCK | ✅ passed |
| 13 | A PDF without a text layer (scan) is OCR'd instead of being let through. | card found -> BLOCK | ✅ passed |
| 14 | Without a local OCR engine an image is never sent unchecked (in-process path). | FileInspectionError ocr_unavailable | ✅ passed |
| 15 | A document without sensitive content is allowed. | ALLOW | ✅ passed |
| 16 | Files that cannot be inspected completely or safely are rejected (NO SCAN - NO SEND). — legacy binary .doc | FileInspectionError with the given code | ✅ passed |
| 17 | Files that cannot be inspected completely or safely are rejected (NO SCAN - NO SEND). — unknown OLE container | FileInspectionError with the given code | ✅ passed |
| 18 | Files that cannot be inspected completely or safely are rejected (NO SCAN - NO SEND). — corrupt .xls | FileInspectionError with the given code | ✅ passed |
| 19 | Files that cannot be inspected completely or safely are rejected (NO SCAN - NO SEND). — plain ZIP archive | FileInspectionError with the given code | ✅ passed |
| 20 | Files that cannot be inspected completely or safely are rejected (NO SCAN - NO SEND). — Windows executable | FileInspectionError with the given code | ✅ passed |
| 21 | Files that cannot be inspected completely or safely are rejected (NO SCAN - NO SEND). — text renamed to .pdf (type mismatch) | FileInspectionError with the given code | ✅ passed |
| 22 | Files that cannot be inspected completely or safely are rejected (NO SCAN - NO SEND). — DOCX renamed to .png (type mismatch) | FileInspectionError with the given code | ✅ passed |
| 23 | Files that cannot be inspected completely or safely are rejected (NO SCAN - NO SEND). — empty file | FileInspectionError with the given code | ✅ passed |
| 24 | Files that cannot be inspected completely or safely are rejected (NO SCAN - NO SEND). — oversized file | FileInspectionError with the given code | ✅ passed |
| 25 | Files that cannot be inspected completely or safely are rejected (NO SCAN - NO SEND). — corrupt DOCX | FileInspectionError with the given code | ✅ passed |
| 26 | Files that cannot be inspected completely or safely are rejected (NO SCAN - NO SEND). — zip bomb (huge compression ratio) | FileInspectionError with the given code | ✅ passed |
| 27 | Files that cannot be inspected completely or safely are rejected (NO SCAN - NO SEND). — too many zip entries | FileInspectionError with the given code | ✅ passed |
| 28 | Files that cannot be inspected completely or safely are rejected (NO SCAN - NO SEND). — XXE external entity in XML | FileInspectionError with the given code | ✅ passed |
| 29 | Files that cannot be inspected completely or safely are rejected (NO SCAN - NO SEND). — billion laughs in XML | FileInspectionError with the given code | ✅ passed |
| 30 | Files that cannot be inspected completely or safely are rejected (NO SCAN - NO SEND). — DTD inside DOCX part | FileInspectionError with the given code | ✅ passed |
| 31 | Files that cannot be inspected completely or safely are rejected (NO SCAN - NO SEND). — JSON nested too deep | FileInspectionError with the given code | ✅ passed |
| 32 | Files that cannot be inspected completely or safely are rejected (NO SCAN - NO SEND). — invalid JSON | FileInspectionError with the given code | ✅ passed |
| 33 | Files that cannot be inspected completely or safely are rejected (NO SCAN - NO SEND). — truncated PNG | FileInspectionError with the given code | ✅ passed |
| 34 | Files that cannot be inspected completely or safely are rejected (NO SCAN - NO SEND). — too much text | FileInspectionError with the given code | ✅ passed |
| 35 | An image whose declared pixel count is enormous is refused before decoding. | too_large / unreadable | ✅ passed |
| 36 | A document that takes too long is killed and blocked (worker wall-clock limit). | FileInspectionError timeout | ✅ passed |
| 37 | A CSV saved with a .txt name is treated by its real content. | kind csv | ✅ passed |

### Regression: original test scripts (5)

| # | What it checks | Expected | Result |
|---|---|---|---|
| 1 | Existing detection / policy / PDF / intelligence behaviour is preserved. — legacy script test_categories.py | exit code 0 | ✅ passed |
| 2 | Existing detection / policy / PDF / intelligence behaviour is preserved. — legacy script test_intelligence.py | exit code 0 | ✅ passed |
| 3 | Existing detection / policy / PDF / intelligence behaviour is preserved. — legacy script test_pdf.py | exit code 0 | ✅ passed |
| 4 | Existing detection / policy / PDF / intelligence behaviour is preserved. — legacy script test_policy.py | exit code 0 | ✅ passed |
| 5 | Existing detection / policy / PDF / intelligence behaviour is preserved. — legacy script test_scanner.py | exit code 0 | ✅ passed |

### Size limits, rate limits, secure config, passwords, logging (24)

| # | What it checks | Expected | Result |
|---|---|---|---|
| 1 | A Content-Length above the limit is rejected before the body is read. | 413 | ✅ passed |
| 2 | A chunked body that grows past the limit is cut off with 413. | 413 | ✅ passed |
| 3 | Normal requests are unaffected. | 200 | ✅ passed |
| 4 | A non-numeric Content-Length is a malformed request. | 400 | ✅ passed |
| 5 | Only the file-scan endpoint accepts large bodies, and still bounded. | 15 MB for files, 2 MB elsewhere | ✅ passed |
| 6 | A client exceeding its budget is throttled; other clients are not affected; tokens refill. | deny after burst, allow other key, allow after refill | ✅ passed |
| 7 | When all scan slots are busy, the next caller gets Busy (-> HTTP 503, extension fails closed). | Busy | ✅ passed |
| 8 | The API refuses to start with weak, placeholder or legacy security settings. — old example admin token | ConfigError | ✅ passed |
| 9 | The API refuses to start with weak, placeholder or legacy security settings. — short database password | ConfigError | ✅ passed |
| 10 | The API refuses to start with weak, placeholder or legacy security settings. — placeholder database password | ConfigError | ✅ passed |
| 11 | The API refuses to start with weak, placeholder or legacy security settings. — missing database password | ConfigError | ✅ passed |
| 12 | The API refuses to start with weak, placeholder or legacy security settings. — low-entropy long secret | ConfigError | ✅ passed |
| 13 | The API refuses to start with weak, placeholder or legacy security settings. — legacy shared extension token | ConfigError | ✅ passed |
| 14 | The API refuses to start with weak, placeholder or legacy security settings. — weak demo password switch | ConfigError | ✅ passed |
| 15 | The API refuses to start with weak, placeholder or legacy security settings. — DEBUG on a public HTTPS deployment | ConfigError | ✅ passed |
| 16 | Strong random secrets pass the start-up check. | no problems | ✅ passed |
| 17 | Weak passwords (including the old test/test demo account) are rejected. — test | only the strong password passes | ✅ passed |
| 18 | Weak passwords (including the old test/test demo account) are rejected. — 11 chars | only the strong password passes | ✅ passed |
| 19 | Weak passwords (including the old test/test demo account) are rejected. — no digit | only the strong password passes | ✅ passed |
| 20 | Weak passwords (including the old test/test demo account) are rejected. — no upper | only the strong password passes | ✅ passed |
| 21 | Weak passwords (including the old test/test demo account) are rejected. — common password | only the strong password passes | ✅ passed |
| 22 | Weak passwords (including the old test/test demo account) are rejected. — repetitive | only the strong password passes | ✅ passed |
| 23 | Weak passwords (including the old test/test demo account) are rejected. — strong | only the strong password passes | ✅ passed |
| 24 | Structured security logs drop prompt text, values, secrets, mappings and file names. | only metadata keys remain | ✅ passed |

### Regex performance / DoS (27)

| # | What it checks | Expected | Result |
|---|---|---|---|
| 1 | 20,000 characters of ordinary Greek text are scanned in under 1 second (was 82 s). | < 1.0 s | ✅ passed |
| 2 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of '0' | < 1.0 s | ✅ passed |
| 3 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of '1' | < 1.0 s | ✅ passed |
| 4 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of '2' | < 1.0 s | ✅ passed |
| 5 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of 'a' | < 1.0 s | ✅ passed |
| 6 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of '!' | < 1.0 s | ✅ passed |
| 7 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of '_' | < 1.0 s | ✅ passed |
| 8 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of '`' | < 1.0 s | ✅ passed |
| 9 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of '{' | < 1.0 s | ✅ passed |
| 10 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of '1,' | < 1.0 s | ✅ passed |
| 11 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of '1/' | < 1.0 s | ✅ passed |
| 12 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of '1 ' | < 1.0 s | ✅ passed |
| 13 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of 'a.' | < 1.0 s | ✅ passed |
| 14 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of 'a@' | < 1.0 s | ✅ passed |
| 15 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of 'x:' | < 1.0 s | ✅ passed |
| 16 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of 'Aa1!' | < 1.0 s | ✅ passed |
| 17 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of 'sk-' | < 1.0 s | ✅ passed |
| 18 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of 'AKIA' | < 1.0 s | ✅ passed |
| 19 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of 'eyJ' | < 1.0 s | ✅ passed |
| 20 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of 'server=a;' | < 1.0 s | ✅ passed |
| 21 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of 'λ ' | < 1.0 s | ✅ passed |
| 22 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of 'διάγνωση ' | < 1.0 s | ✅ passed |
| 23 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of '1\u2063' | < 1.0 s | ✅ passed |
| 24 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of '\u200b' | < 1.0 s | ✅ passed |
| 25 | Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear. — 20k chars of 'a"+"' | < 1.0 s | ✅ passed |
| 26 | 100,000 characters (the per-file text ceiling) are scanned in under 5 seconds. | < 5.0 s | ✅ passed |
| 27 | The scanner refuses input beyond its hard ceiling instead of spending unbounded CPU. | ScanInputTooLarge | ✅ passed |

### Pseudonymization & central policy (7)

| # | What it checks | Expected | Result |
|---|---|---|---|
| 1 | A value whose label is in the previous message is still hidden (old leak NG-08). | account number not in outgoing text | ✅ passed |
| 2 | The same ΑΦΜ gets the same pseudonym in every message of the conversation. | one token used twice, value absent | ✅ passed |
| 3 | Restoring replaces only tokens issued in this vault; foreign tokens stay as they are. | [AFM_001] restored, [AFM_009] untouched | ✅ passed |
| 4 | Entity offsets of the joined text are mapped back to each message correctly. | local offsets inside each message | ✅ passed |
| 5 | NO SCAN - NO SEND: an uninspectable file always maps to BLOCK. | BLOCK | ✅ passed |
| 6 | Evasion signals require user confirmation. | WARN | ✅ passed |
| 7 | A finding type the policy does not know is warned, never allowed. | WARN | ✅ passed |

### Smart BLOCK — safe rewrite (v2.1) (15)

| # | What it checks | Expected | Result |
|---|---|---|---|
| 1 | A blocked prompt gets a safe version without the secret, verified by a new scan. — API key in a debugging question | offer exists, secret absent, re-scan not BLOCK | ✅ passed |
| 2 | A blocked prompt gets a safe version without the secret, verified by a new scan. — password with label | offer exists, secret absent, re-scan not BLOCK | ✅ passed |
| 3 | A blocked prompt gets a safe version without the secret, verified by a new scan. — private key block | offer exists, secret absent, re-scan not BLOCK | ✅ passed |
| 4 | A blocked prompt gets a safe version without the secret, verified by a new scan. — connection string | offer exists, secret absent, re-scan not BLOCK | ✅ passed |
| 5 | A blocked prompt gets a safe version without the secret, verified by a new scan. — card number with slashes | offer exists, secret absent, re-scan not BLOCK | ✅ passed |
| 6 | A blocked prompt gets a safe version without the secret, verified by a new scan. — card hidden with invisible separators | offer exists, secret absent, re-scan not BLOCK | ✅ passed |
| 7 | A blocked prompt gets a safe version without the secret, verified by a new scan. — two different secrets | offer exists, secret absent, re-scan not BLOCK | ✅ passed |
| 8 | The rest of the user's text is preserved so the AI can still help. | question text intact, placeholder in place of the key | ✅ passed |
| 9 | Card + ΑΦΜ: the card is removed, the ΑΦΜ stays and will be pseudonymized at send. | action_after REDACT, card gone, ΑΦΜ present | ✅ passed |
| 10 | The offer says what was removed (labels and counts, never values). | label + count for each type | ✅ passed |
| 11 | Our placeholders after a label are not themselves treated as passwords. | ALLOW | ✅ passed |
| 12 | A real secret glued to a placeholder is still detected. | BLOCK | ✅ passed |
| 13 | Nothing to rewrite when nothing is blocked. | None | ✅ passed |
| 14 | If the re-scan would still BLOCK, no offer is made (NO SCAN - NO SEND). | None | ✅ passed |
| 15 | Overlapping blocked spans are merged, so text is not corrupted. | one placeholder, surrounding text intact | ✅ passed |

### Unicode / zero-width / homoglyph evasion (47)

| # | What it checks | Expected | Result |
|---|---|---|---|
| 1 | Invisible characters between every card digit must not hide the card number. — card digits separated by zero width space | BLOCK | ✅ passed |
| 2 | Invisible characters between every card digit must not hide the card number. — card digits separated by zero width non-joiner | BLOCK | ✅ passed |
| 3 | Invisible characters between every card digit must not hide the card number. — card digits separated by zero width joiner | BLOCK | ✅ passed |
| 4 | Invisible characters between every card digit must not hide the card number. — card digits separated by word joiner | BLOCK | ✅ passed |
| 5 | Invisible characters between every card digit must not hide the card number. — card digits separated by BOM / zero width no-break space | BLOCK | ✅ passed |
| 6 | Invisible characters between every card digit must not hide the card number. — card digits separated by function application | BLOCK | ✅ passed |
| 7 | Invisible characters between every card digit must not hide the card number. — card digits separated by invisible times | BLOCK | ✅ passed |
| 8 | Invisible characters between every card digit must not hide the card number. — card digits separated by invisible separator | BLOCK | ✅ passed |
| 9 | Invisible characters between every card digit must not hide the card number. — card digits separated by invisible plus | BLOCK | ✅ passed |
| 10 | Invisible characters between every card digit must not hide the card number. — card digits separated by left-to-right mark | BLOCK | ✅ passed |
| 11 | Invisible characters between every card digit must not hide the card number. — card digits separated by right-to-left mark | BLOCK | ✅ passed |
| 12 | Invisible characters between every card digit must not hide the card number. — card digits separated by LRE bidi embedding | BLOCK | ✅ passed |
| 13 | Invisible characters between every card digit must not hide the card number. — card digits separated by RLO bidi override | BLOCK | ✅ passed |
| 14 | Invisible characters between every card digit must not hide the card number. — card digits separated by LRI bidi isolate | BLOCK | ✅ passed |
| 15 | Invisible characters between every card digit must not hide the card number. — card digits separated by PDI bidi isolate | BLOCK | ✅ passed |
| 16 | Invisible characters between every card digit must not hide the card number. — card digits separated by combining grapheme joiner | BLOCK | ✅ passed |
| 17 | Invisible characters between every card digit must not hide the card number. — card digits separated by variation selector-16 | BLOCK | ✅ passed |
| 18 | Invisible characters between every card digit must not hide the card number. — card digits separated by tag character | BLOCK | ✅ passed |
| 19 | Invisible characters between every card digit must not hide the card number. — card digits separated by Mongolian vowel separator | BLOCK | ✅ passed |
| 20 | Invisible characters inside an API key must not hide it. — API key interleaved with zero width space | BLOCK | ✅ passed |
| 21 | Invisible characters inside an API key must not hide it. — API key interleaved with zero width non-joiner | BLOCK | ✅ passed |
| 22 | Invisible characters inside an API key must not hide it. — API key interleaved with zero width joiner | BLOCK | ✅ passed |
| 23 | Invisible characters inside an API key must not hide it. — API key interleaved with word joiner | BLOCK | ✅ passed |
| 24 | Invisible characters inside an API key must not hide it. — API key interleaved with BOM / zero width no-break space | BLOCK | ✅ passed |
| 25 | Invisible characters inside an API key must not hide it. — API key interleaved with function application | BLOCK | ✅ passed |
| 26 | Invisible characters inside an API key must not hide it. — API key interleaved with invisible times | BLOCK | ✅ passed |
| 27 | Invisible characters inside an API key must not hide it. — API key interleaved with invisible separator | BLOCK | ✅ passed |
| 28 | Invisible characters inside an API key must not hide it. — API key interleaved with invisible plus | BLOCK | ✅ passed |
| 29 | Invisible characters inside an API key must not hide it. — API key interleaved with left-to-right mark | BLOCK | ✅ passed |
| 30 | An ΑΦΜ split by zero-width spaces is detected and its digits are redacted. | AFM finding, value not visible after redaction | ✅ passed |
| 31 | An IBAN with zero-width joiners is detected. | IBAN finding | ✅ passed |
| 32 | Card groups separated by no-break / thin / ideographic spaces. | BLOCK | ✅ passed |
| 33 | Look-alike letters / alternative digits must not hide credentials or cards. — Cyrillic ѕ (U+0455) in sk- prefix | BLOCK | ✅ passed |
| 34 | Look-alike letters / alternative digits must not hide credentials or cards. — Cyrillic к/о in key body | BLOCK | ✅ passed |
| 35 | Look-alike letters / alternative digits must not hide credentials or cards. — Greek capitals in AWS key | BLOCK | ✅ passed |
| 36 | Look-alike letters / alternative digits must not hide credentials or cards. — full-width characters | BLOCK | ✅ passed |
| 37 | Look-alike letters / alternative digits must not hide credentials or cards. — mathematical bold digits in card | BLOCK | ✅ passed |
| 38 | Look-alike letters / alternative digits must not hide credentials or cards. — Arabic-Indic digits in card | BLOCK | ✅ passed |
| 39 | Sensitive labels written with case / accent / script variations are still recognised. — PASSWORD upper case | BLOCK | ✅ passed |
| 40 | Sensitive labels written with case / accent / script variations are still recognised. — PaSsWoRd mixed case | BLOCK | ✅ passed |
| 41 | Sensitive labels written with case / accent / script variations are still recognised. — Greek upper case label | BLOCK | ✅ passed |
| 42 | Sensitive labels written with case / accent / script variations are still recognised. — Greek with accents | BLOCK | ✅ passed |
| 43 | Sensitive labels written with case / accent / script variations are still recognised. — Greek label with Latin look-alikes | BLOCK | ✅ passed |
| 44 | Invisible characters inside a word or number produce an OBFUSCATED_TEXT finding. | OBFUSCATED_TEXT | ✅ passed |
| 45 | Emoji ZWJ sequences and soft hyphens from copied web text are not treated as evasion. | no OBFUSCATED_TEXT, ALLOW | ✅ passed |
| 46 | Every normalised character maps back to its index in the ORIGINAL text. | index_map points at the visible characters | ✅ passed |
| 47 | Redaction removes the original characters, including the invisible ones inside the value. | no digit of the card remains | ✅ passed |

## Detailed results — browser extension (node --test)

| # | What it checks | Result |
|---|---|---|
| 1 | content script receives pseudonymized text but never real values | ✅ passed |
| 2 | content script cannot read the vault or restore values (DOM exposure) | ✅ passed |
| 3 | extension page can restore values locally | ✅ passed |
| 4 | vault snapshot lists pseudonyms only | ✅ passed |
| 5 | messages from another extension are ignored | ✅ passed |
| 6 | NO SCAN - NO SEND: without enrolment the scan fails (content script must block) | ✅ passed |
| 7 | scan requests carry the per-install credential, never a shared token | ✅ passed |
| 8 | a revoked credential (401) is forgotten so the extension cannot keep sending | ✅ passed |
| 9 | file scans include the file name hint for real-type checking | ✅ passed |
