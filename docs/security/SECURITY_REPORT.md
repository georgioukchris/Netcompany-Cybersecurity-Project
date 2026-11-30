# Final Security Report — NexGuard v2.0 hardening

> **Current state (2.7.0, 2026-11-30).** This report describes the v2.0 hardening of 2026-11-29; the project has
> since gone through three more audits. What protects the system today is listed in [`SECURITY.md`](../../SECURITY.md)
> (controls table + known limitations) and in the [`CHANGELOG`](../../CHANGELOG.md). Every CI run executes the whole
> suite (unit, PostgreSQL integration incl. the least-privilege database role, real-browser tests of the pages and of
> the extension's Prompt Guard, Node tests, pre-commit hooks, gitleaks, pip-audit, bandit, trivy, coverage floor) and
> publishes the per-test results; the copy for this release is [`SECURITY_TEST_RESULTS.md`](SECURITY_TEST_RESULTS.md).
> Still open (human actions): revoke the leaked Gemini key, remove `refs/pull/1/head` via GitHub Support, test on the
> live AI sites, sign the extension.

Base: commit `deffa41` (audited 2026-11-29). Result: branch `security-hardening`.
Detailed test evidence: `SECURITY_TEST_RESULTS.md`. Checklist: `REMEDIATION_PLAN.md`. Controls and limitations: `SECURITY.md`.

## 1. Old state (measured during the audit)

- A **live Google API key** was published in `.env.example`.
- **ReDoS:** 20,000 characters of ordinary text took **82–103 s** of CPU, on an **unauthenticated** `/api/scan`.
- **Detection bypass:** invisible characters, `/` separators, line splits and look-alike letters all got data through. 48 of the 114 new detection tests fail on the old code.
- **Only PDFs were inspected.** DOCX, XLSX, CSV, images and other files went out unchecked; scanned PDFs went out after one click with no record.
- **Real values were written back into the AI site's DOM**, and the whole vault was broadcast to every AI tab.
- **Prompt Guard was off by default** and could be switched off by the user.
- **Weak defaults:** one shared static extension token, a static all-powerful admin token, a `test/test` demo account that could be promoted to admin.
- **Context-split leak** in `/api/chat`.
- **Supply chain:** no tests runnable under pytest, no CI, no lock file, container running as root.

## 2. New state

| Area | Now |
|---|---|
| Detection | Unicode-safe normalisation (format and combining characters removed, look-alike letters mapped to Latin, mapping to the original text kept). Linear-time detectors over cased / Latin / joined-line / reversed / digit-run / base64 views. Luhn, ΑΦΜ, ΑΜΚΑ and IBAN mod-97 validation. Obfuscation signal. |
| Performance | 20 KB in **0.27 s**, 100 KB in **1.46 s**; worst of 135 adversarial 20 KB inputs **0.113 s**. Size cap (413), per-client rate limit (429), concurrency gates (503). |
| Files | **Every** attachment is checked. The real type is detected from the content; extraction runs in an isolated worker with limits; OCR for images and scans; zip-bomb, XXE and JSON-depth defences. Anything uninspectable is blocked and logged. |
| Prompt Guard | Mandatory and server-driven (`/api/extension/policy`), with no user switch. Ctrl/⌘+Enter and form-submit are guarded too. Managed-storage support. No send without enrolment or without the backend. |
| Privacy | The AI page only ever contains pseudonyms. Real values appear only in the extension's Restore view (`textContent`). The vault is never broadcast and is readable only by extension pages. |
| Identity | Per-install, revocable, expiring, rotating extension credentials with reuse detection. Scan endpoints authenticated; identity never taken from the request body. Read-only admin token. 12-character password policy. Sessions revoked on role change. |
| Configuration | Start-up refuses weak, placeholder or legacy secrets. Clean `.env.example`. No demo accounts. Docs off by default. Host allow-list. CSP `connect-src 'self'`. |
| Ops | Non-root, read-only container; CI with SAST, SCA, secret and container scanning; structured security logs with no content; policy audit trail. |

## 3. Vulnerabilities fixed

Fully fixed and verified by executed tests: **NG-02, NG-04, NG-05, NG-07, NG-08, NG-09, NG-10, NG-11, NG-12, NG-18, NG-19, NG-20, NG-22, NG-23**.
Fixed in code, without an HTTP-level test: **NG-13** (Host allow-list / CSP).
Code part fixed; human action still required: **NG-01** (key removed from the file; it still needs revocation and a history purge).

## 4. Vulnerabilities that remain (partially or fully)

| ID | Remaining risk | Severity now |
|---|---|---|
| NG-01 | The key is still in public git history and **is not revoked** until the owner revokes it | **Critical until revoked** |
| NG-06 | The extension is not a network boundary (uninstall, other browser/device, native apps) | High (architectural); needs enterprise policy and egress controls |
| NG-03 | Paraphrased, translated or creatively encoded data can still pass pattern-based detection | Medium |
| NG-15 | Edit-and-resend, regenerate, voice and connectors not verified on the live sites | Medium |
| NG-14 | No hashed lock file or digest-pinned images yet (needs network) | Medium |
| NG-16 | Throttling state is per process | Low |
| NG-17 | Dead OAuth helper code | Low |
| NG-21 | Unlabelled ΑΦΜ without checksum; the 8-character password heuristic may give false positives | Low / Info |

## 5. Tests

- **308 security tests executed: 308 passed, 0 failed, 0 skipped** (299 pytest + 9 Node), including 22 for the v2.1 safe-rewrite feature.
- Coverage areas, all from the requested list: Unicode evasion, zero-width characters, split API keys, cards with separators, Greek personal data, all supported file types, malformed documents, oversized payloads, regex performance, authentication bypass, authorization bypass, session abuse, Prompt Guard bypass, DOM data exposure, pseudonymisation failures, fail-closed behaviour.
- **Negative control:** the same 114 detection tests fail 48 times on the original code.
- **Tests that failed: none** in the final run. Failures during development were fixed in the code, not in the tests:
  - an IBAN written one character at a time;
  - CSV values after a comma not detected as ΑΦΜ;
  - an over-strict static check.

## 6. Known limitations of this verification

- No real HTTP server, PostgreSQL or browser in this sandbox. API tests call the real endpoint functions through a Starlette shim with an in-memory database.
- `bandit`, `semgrep`, `pip-audit`, `gitleaks` and `trivy` could not be installed. They run in the provided CI workflow, which has not yet been executed.
- Greek OCR was not tested (no `ell` model in the sandbox); the Docker image installs it.
- No real `.xls` workbook could be generated offline; only the fail-closed path for XLS is tested.
- Benchmarks come from one sandbox machine. Absolute times will differ; the linear growth is the important result.

## 7. Production readiness (qualitative)

**Not yet production-ready. It is ready for a controlled pilot after the human actions below.**

Before any real data:

1. Revoke the leaked key and purge it from history.
2. Run the CI workflow and an end-to-end test with real FastAPI/PostgreSQL and the three AI sites.
3. Generate the hashed lock file.
4. Deploy behind HTTPS with `ALLOWED_HOSTS`.
5. Force-install the extension through enterprise policy.

For organisation-wide enforcement, add network egress controls; the extension alone cannot stop a user who bypasses the browser. No numeric maturity score is given: there is no operational data to support one.
