# Compliance Center (EU & Greek regulatory compliance)

The Compliance Center (`/compliance/`) helps an organisation **organise** its work on GDPR, the Greek employee-privacy
rules, ePrivacy, NIS2, the AI Act, the CRA and (optionally) DORA: which rules apply to it, what each requires, what
it has done, and the evidence behind it.

> **It is a working tool, not a certification.** NexGuard never declares an organisation "compliant". Every
> requirement catalogue is a **draft** (`review_status: "draft"`) until a lawyer or the DPO reviews it in the app,
> and every report carries that disclaimer. Status values come only from people and verified evidence.

## Architecture

```
backend/compliance/
  model.py            statuses, risk levels, roles → permissions, module dataclasses
  conditions.py       declarative applicability conditions (eq, ne, in, gte, lte, truthy, all, any, not) with reasons
  registry.py         loads + validates the framework modules and catalogues (FRAMEWORK_MODULES)
  assessment.py       status rules, four-eyes, effective status (EXPIRED / REQUIRES_REVIEW), gap analysis
  records.py          register records: validation, field encryption, workflows, legal deadlines
  evidence.py         evidence hash chain (versioned, tamper-evident)
  collectors.py       automatic evidence from NexGuard itself (DLP policy, MFA, ledger, retention, SBOM, ...)
  reports.py          CSV / HTML (print → PDF) reports, CSV-injection guard, report CSP
  store.py            PostgreSQL layer; every change is written to the audit ledger in the same transaction
  frameworks/<id>.py  one module per regulation: facts, applicability, registers, workflows, deadlines
  catalog/<id>.json   versioned requirement catalogue per regulation (official source, dates, amendments)
  catalog/controls.json  NexGuard controls and the requirements each one supports
backend/api/compliance/           /api/v1/compliance/... (one module per area: organisation, requirements,
                                   registers, evidence, work, reports, members; common.py = auth context)
frontend/compliance-center/        the UI (strict CSP, all text in frontend/shared/i18n/el.json)
database/migrations/0006_compliance.sql
```

**Adding a regulation** = a module in `frameworks/`, a catalogue in `catalog/`, its name in
`registry.FRAMEWORK_MODULES`. The registry refuses to start on a malformed catalogue (unknown keys, missing source,
duplicate ids, a control pointing to an unknown requirement), and the engine tests run against every module.
**A legal update** is a catalogue change with a higher `version`: requirements whose version changed show
`REQUIRES_REVIEW` until someone looks at them again.

### Statuses

`NOT_ASSESSED`, `NOT_APPLICABLE`, `GAP_IDENTIFIED`, `IN_PROGRESS`, `IMPLEMENTED`, `VERIFIED`, `EXPIRED`,
`REQUIRES_REVIEW`. Rules enforced on the server (`assessment.check_status_change`):

- `VERIFIED` needs the *verify* permission **and** at least one verified, unexpired evidence item that was not
  added only by the same person (four-eyes).
- `NOT_APPLICABLE` needs the *legal decision* permission and a written justification (20+ characters).
- `EXPIRED` and `REQUIRES_REVIEW` are derived (expired evidence, changed requirement) and cannot be set by hand.
- Every change is kept in `compliance_status_history`, which the application database role cannot rewrite.

### Applicability

The organisation profile holds facts that **people** answer (size, sector, establishment, role towards AI systems,
products placed on the market, ...). Each framework proposes applicability from those facts with written reasons;
an unanswered fact gives "unknown", never a guess. A proposal becomes a decision only when a person with the
legal-decision permission records it, and a second person reviews it (four-eyes).

### Evidence

Each evidence item is a chain of versions: `chain_hash(prev, tenant, evidence, version, body_hash, author,
created_at)`, anchored in the tamper-evident audit ledger. A new version resets verification. Verification is by a
different person than the author. The detail view recomputes the chain and shows whether it is intact. Evidence has a
retention period (default 6 years) and an expiry date; `purge_expired` runs with the daily retention job.

### Registers and deadlines

Registers (e.g. GDPR data-subject requests, breaches, NIS2 incidents) are typed records with a workflow. Personal
fields are encrypted (`crypto_box`, AAD `compliance:<tenant>:<register>:<field>`) and shown masked to roles without
the *sensitive* permission. Legal deadlines are computed from the record (e.g. GDPR breach 72 h, data-subject
request 1 month / extended; NIS2 24 h early warning, 72 h notification, final report one month later; CRA 24 h /
72 h) and disappear once met or the record is closed.

### Employee privacy (ν. 4624/2019)

Monitoring purposes are limited to an allowed list; productivity scoring, automated performance evaluation and
automated employment decisions are **rejected by the server** (`PROHIBITED_PURPOSES`). An investigation into a
specific employee needs an authorisation recorded by one person and approved by another with the
*authorise investigation* permission. The incident view enforces it: a person's other incidents (the
"same source" context of a case) are shown only while an authorised investigation of the `default`
organisation names that incident and its period covers today, and each such view is an audit event
(`investigation_context_viewed`). The same holds for searching the queue for one person (`person` filter):
refused (403) unless a current authorised investigation has that person as its subject; free-text search never
matches people.

### Multi-tenancy and roles

Every query filters by tenant; a request for another tenant answers 404. Roles per tenant:

| Role | View | Edit | Add evidence | Verify | Legal decisions | Sensitive data | Authorise investigation | Export | Members |
|---|---|---|---|---|---|---|---|---|---|
| compliance_admin | ✓ | ✓ | ✓ | ✓ | ✓ | | | ✓ | ✓ |
| dpo | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | |
| security_officer | ✓ | ✓ | ✓ | | | ✓ | | ✓ | |
| legal_reviewer | ✓ | | | ✓ | ✓ | ✓ | ✓ | ✓ | |
| internal_auditor | ✓ | | ✓ | ✓ | | | | ✓ | |
| executive_readonly | ✓ | | | | | | | ✓ | |

On a fresh installation the platform administrators become `compliance_admin` of the `default` tenant (once, while
it has no members). The last `compliance_admin` of a tenant cannot be removed.

Access requires a signed-in session with MFA (`COMPLIANCE_MFA=optional` relaxes this for local demos only); writes
also need a same-origin `Origin` header and are rate-limited.

## Frameworks and applicability matrix

| Framework | Instrument | Catalogue | Requirements | Registers | Applicability |
|---|---|---|---|---|---|
| GDPR | Κανονισμός (ΕΕ) 2016/679 | v2026.12.1, draft | 32 | `gdpr_processing`, `gdpr_inventory`, `gdpr_dsr`, `gdpr_breach`, `gdpr_dpia`, `gdpr_processors`, `gdpr_transfers`, `gdpr_notices`, `gdpr_consent`, `gdpr_retention`, `gdpr_dpo` | Άρθρα 2–3: επεξεργασία προσωπικών δεδομένων από εγκατάσταση στην ΕΕ ή στόχευση προσώπων στην ΕΕ. |
| ν. 4624/2019 | Νόμος 4624/2019 (ΦΕΚ Α' 137/29.08.2019) | v2026.12.1, draft | 2 | `gr_monitoring_purposes`, `gr_employee_notices`, `gr_ai_usage_policy`, `gr_proportionality`, `gr_investigations`, `gr_monitoring_access_reviews` | Επεξεργασία δεδομένων εργαζομένων στην Ελλάδα (ν. 4624/2019, άρθρο 27), πάνω στον GDPR. |
| ePrivacy / ν. 3471/2006 | Οδηγία 2002/58/ΕΚ — ν. 3471/2006 (ΦΕΚ Α' 133/28.06.2006) | v2026.12.1, draft | 3 | `eprivacy_terminal_access` | Άρθρο 5(3) της Οδηγίας / άρθρο 4 παρ. 5 ν. 3471/2006 για πρόσβαση σε τερματικό εξοπλισμό· τα υπόλοιπα άρθρα κυρίως για παρόχους. Η εφαρμογή σε εταιρικές συσκευές απαιτεί νομική εκτίμηση. |
| NIS2 | Οδηγία (ΕΕ) 2022/2555 — ν. 5160/2024 (ΦΕΚ Α' 195/27.11.2024) | v2026.12.1, draft | 5 | `nis2_risks`, `nis2_assets`, `nis2_policies`, `nis2_incidents`, `nis2_suppliers`, `nis2_vulnerabilities`, `nis2_access_reviews`, `nis2_bcdr`, `nis2_training`, `nis2_management_approvals` | Άρθρο 2: μεσαίες και μεγάλες οντότητες των Παραρτημάτων I/II, καθώς και ειδικές περιπτώσεις ανεξαρτήτως μεγέθους. Η κατάταξη σε βασική / σημαντική οντότητα (Άρθρο 3) τεκμηριώνεται χωριστά. |
| AI Act | Κανονισμός (ΕΕ) 2024/1689 (όπως τροποποιήθηκε με το Digital Omnibus on AI) | v2026.12.1, draft | 8 | `ai_systems`, `ai_models`, `ai_literacy`, `ai_incidents` | Άρθρο 2: πάροχοι και φορείς εφαρμογής συστημάτων AI. Οι υποχρεώσεις εξαρτώνται από ρόλο και ταξινόμηση. |
| CRA | Κανονισμός (ΕΕ) 2024/2847 | v2026.12.1, draft | 4 | `cra_products`, `cra_components`, `cra_vulnerabilities`, `cra_updates`, `cra_secure_development` | Άρθρο 2: προϊόντα με ψηφιακά στοιχεία που διατίθενται στην αγορά της ΕΕ. Ο πελάτης που απλώς χρησιμοποιεί το NexGuard δεν είναι κατασκευαστής. |
| DORA (optional) | Κανονισμός (ΕΕ) 2022/2554 | v2026.12.1, draft | 10 | `dora_ict_risks`, `dora_ict_assets`, `dora_third_parties`, `dora_incidents`, `dora_resilience_tests`, `dora_recovery` | Άρθρο 2: χρηματοπιστωτικές οντότητες. Οι πάροχοι ΤΠΕ προς αυτές έχουν κυρίως συμβατικές υποχρεώσεις (Άρθρο 30) μέσω των πελατών τους. |

Sources and dates were checked against the official texts (EUR-Lex, ΦΕΚ); each catalogue lists them in `sources`.
The AI Act timeline reflects the Digital Omnibus on AI (high-risk obligations from 2 Dec 2027 for Annex III and
2 Aug 2028 for Annex I); CRA reporting obligations apply from 11 Sep 2026 and the rest from 11 Dec 2027.

## Requirement → control mapping

Controls with a collector can attach evidence automatically ("Collect" in the UI, `POST .../evidence/collect`);
collected evidence still has to be verified by a person.

| Control | Type | Evidence collector | Requirements |
|---|---|---|---|
| `CTL-DLP` Έλεγχος δεδομένων πριν από κάθε αποστολή σε AI (NO SCAN — NO SEND) | technical | dlp_policy | GDPR-5.1.F, GDPR-25, GDPR-32, NIS2-21, GDPR-44 |
| `CTL-PSEUDO` Ψευδωνυμοποίηση πριν από τον πάροχο AI | technical | pseudonymization | GDPR-25, GDPR-32, GDPR-44, GDPR-5.1.C |
| `CTL-MFA` Δύο βημάτων σύνδεση για διαχειριστές | technical | admin_mfa | GDPR-32, NIS2-21, DORA-6 |
| `CTL-LEDGER` Αμετάβλητο ημερολόγιο ελέγχου (hash chain + υπογεγραμμένα checkpoints) | technical | ledger | GDPR-5.2, GDPR-24, NIS2-21, DORA-6 |
| `CTL-RETENTION` Αυτόματη διαγραφή μετά την περίοδο διατήρησης | technical | retention | GDPR-5.1.E, GR4624-27 |
| `CTL-ENCRYPT` Κρυπτογράφηση μυστικών και προσωπικών πεδίων σε ηρεμία | technical | encryption | GDPR-32, GDPR-25 |
| `CTL-SIGNING` Υπογεγραμμένες αποφάσεις και πολιτική για το extension | technical | signing | GDPR-32, CRA-ANNEX-I-1, NIS2-21 |
| `CTL-INCIDENTS` Ουρά περιστατικών, ειδοποιήσεις και SIEM | technical | incidents | GDPR-33, NIS2-23, DORA-17, AIA-73 |
| `CTL-SBOM` SBOM και έλεγχος εξαρτήσεων | technical | sbom | CRA-ANNEX-I-2, NIS2-21 |
| `CTL-ROPA` Αρχείο δραστηριοτήτων και εγκεκριμένες νομικές βάσεις | organisational | — (manual) | GDPR-30, GDPR-6, GDPR-5.1.B, GDPR-5.1.A |
| `CTL-DSR` Διαδικασία αιτημάτων υποκειμένων με προθεσμίες | organisational | — (manual) | GDPR-12, GDPR-15, GDPR-16, GDPR-17, GDPR-18, GDPR-19, GDPR-20, GDPR-21, GDPR-5.1.D |
| `CTL-NOTICES` Ενημερώσεις απορρήτου με εκδόσεις | organisational | — (manual) | GDPR-13, GDPR-12, EPRIV-5.3, GR3471-4.5 |
| `CTL-BREACH` Διαδικασία παραβιάσεων (72 ώρες) | organisational | — (manual) | GDPR-33, GDPR-34 |
| `CTL-DPIA` ΕΑΠΔ πριν από επεξεργασία υψηλού κινδύνου | organisational | — (manual) | GDPR-35, GDPR-36 |
| `CTL-VENDORS` Εκτελούντες, προμηθευτές και συμβάσεις | organisational | — (manual) | GDPR-28, GDPR-26, NIS2-21, DORA-28, DORA-30 |
| `CTL-TRANSFERS` Μητρώο διεθνών διαβιβάσεων | organisational | — (manual) | GDPR-44 |
| `CTL-DPO` Ορισμός ΥΠΔ | organisational | — (manual) | GDPR-37 |
| `CTL-CONSENT` Μηχανισμοί συγκατάθεσης και ανάκλησης | organisational | — (manual) | GDPR-7 |
| `CTL-SPECIAL` Τεκμηρίωση εξαιρέσεων ειδικών κατηγοριών | organisational | — (manual) | GDPR-9, GR4624-22 |
| `CTL-NO-PROFILING` Καμία αξιολόγηση απόδοσης, προφίλ ή αυτοματοποιημένη απόφαση για εργαζομένους | technical | — (manual) | GR4624-27, GDPR-22, AIA-5, AIA-6 |
| `CTL-EMPLOYEE-TRANSPARENCY` Ενημέρωση εργαζομένων, πολιτική χρήσης AI, αναλογικότητα | organisational | — (manual) | GR4624-27, GDPR-13, GDPR-5.1.A, AIA-26 |
| `CTL-TERMINAL` Τεκμηρίωση πρόσβασης στον τερματικό εξοπλισμό (extension) | organisational | — (manual) | EPRIV-5.3, GR3471-4.5, EPRIV-5.1 |
| `CTL-RISK` Μητρώο κινδύνων και απογραφή | organisational | — (manual) | NIS2-21, DORA-6, DORA-8, CRA-13 |
| `CTL-GOVERNANCE` Έγκριση και εποπτεία από τη διοίκηση | organisational | — (manual) | NIS2-20, DORA-5, NIS2-3, GR5160 |
| `CTL-IR-REPORTING` Στάδια αναφοράς περιστατικών (24 ώρες / 72 ώρες / τελική) | organisational | — (manual) | NIS2-23, CRA-14, DORA-19 |
| `CTL-VULN` Διαχείριση ευπαθειών και συντονισμένη γνωστοποίηση (security.txt) | organisational | — (manual) | NIS2-21, CRA-ANNEX-I-2, CRA-14 |
| `CTL-BCDR` Αντίγραφα, επαναφορά και δοκιμές ανάκαμψης | organisational | — (manual) | NIS2-21, DORA-11, DORA-12, DORA-24 |
| `CTL-SECURE-DEV` Ασφαλής ανάπτυξη (SAST, SCA, secrets, container scan, δοκιμές) | technical | — (manual) | CRA-ANNEX-I-1, CRA-13, NIS2-21 |
| `CTL-AI-INVENTORY` Μητρώο συστημάτων AI με τεκμηριωμένη ταξινόμηση | organisational | — (manual) | AIA-3.1, AIA-5, AIA-6, AIA-50, AIA-53 |
| `CTL-AI-LITERACY` Εκπαίδευση γραμματισμού AI και ασφάλειας | organisational | — (manual) | AIA-4, NIS2-20 |
| `CTL-AI-INCIDENTS` Περιστατικά AI και ενημέρωση παρόχου | organisational | — (manual) | AIA-73, AIA-26 |


## API

All paths are under `/api/v1/compliance`; `{tenant}` is the tenant slug.

| Method | Path | Permission |
|---|---|---|
| GET | `/meta` | signed in |
| GET, POST | `/tenants` | signed in / platform admin |
| GET | `/t/{tenant}/requirements`, `/requirements/{id}` | view |
| PUT | `/t/{tenant}/requirements/{id}/status` | edit (+ verify / legal decision, see Statuses) |
| GET, PUT | `/t/{tenant}/profile` | view / edit |
| POST | `/t/{tenant}/applicability/{framework}`, `/applicability/decisions/{id}/review` | legal decision |
| POST | `/t/{tenant}/catalogs/{framework}/review` | legal decision |
| GET, POST | `/t/{tenant}/registers/{register}` | view / edit |
| GET, PATCH | `/t/{tenant}/records/{id}`; POST `/records/{id}/transition` | view / edit (per workflow) |
| GET, POST | `/t/{tenant}/evidence`; POST `/evidence/collect` | view / add evidence |
| GET | `/t/{tenant}/evidence/{id}` (with chain check) | view |
| POST | `/t/{tenant}/evidence/{id}/versions`, `/evidence/{id}/review` | add evidence / verify |
| GET, POST | `/t/{tenant}/remediations`; POST `/remediations/{id}/state` | view / edit |
| GET, POST | `/t/{tenant}/assessments` | view / edit |
| GET | `/t/{tenant}/overview` | view |
| GET | `/t/{tenant}/reports/{kind}.{csv|html}` | export |
| GET, POST, DELETE | `/t/{tenant}/members[/{user}/{role}]` | members |
| PUT | `/t/{tenant}/settings` | members |

Report kinds: `unified`, `gdpr` (with ν. 4624/2019 and ePrivacy), `dpia`, `nis2`, `ai_act`, `cra`, `dora`,
`evidence`. PDF = open the HTML report and print to PDF (the report page is self-contained under its own CSP).

## Known limitations

- The catalogues are drafts prepared from the official texts; they need legal review before relying on them, and
  they cover the main obligations, not every article or every national implementing act. For that review, Reports →
  **Πακέτο νομικού ελέγχου καταλόγων** (`/t/{tenant}/reports/legal_review.html|csv`) lists every requirement with its
  provision, source and dates, the catalogue version and checksum, empty «Ορθό;» / «Διόρθωση» columns and a sign-off
  block. The pack states nothing as correct; the binding approval is still recorded in the app (Έλεγχος καταλόγου)
  and applies only to the checksum it was given for.
- PDF export is the browser's print-to-PDF of the HTML report; there is no server-side PDF renderer.
- The Compliance Center UI is covered by unit, API, PostgreSQL integration tests and one real-browser walk-through
  (`tests/integration/test_compliance_browser.py`, CI only: it needs PostgreSQL).
- The app generates no legal interpretation with AI at runtime. The catalogues themselves were prepared with AI
  assistance and stay `draft` until a person reviews them.
