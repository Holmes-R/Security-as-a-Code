# Compliance and evidence management

The compliance module is additive to the existing evaluator and historical run contracts. Migration 007 creates organization-scoped framework, requirement, mapping, evidence, review and assessment records. Existing evaluator files and earlier migrations are unchanged.

## Frameworks and licensing

The registry names SOC 2 (AICPA 2017 Trust Services Criteria), ISO/IEC 27001:2022, NIST CSF 2.0, PCI DSS 4.0.1 and OWASP ASVS 4.0.3 with publisher URLs. These are reference identifiers, **not embedded normative control text or a claim of licensed redistribution**. Administrators can register organization frameworks and brief requirement titles/reference links. Operators must obtain the authoritative edition and rights separately. The publisher URL and edition are stored with each definition. Framework → domain → requirement → mapping → evidence → assessment are separate records; requirements and mappings support many-to-many relationships.

Mappings support `full`, `partial`, `manual`, `inherited` and `not_applicable`. Partial/manual/excluded mappings require justification. They identify the application, internal catalog control, optional hosted policy, owner and review due date. A mapping never asserts certification by itself. The latest saved application run provides a technical decision snapshot for a reviewer; an assessment freezes its technical snapshot, selected evidence IDs, judgment, timestamp and reviewer. Published policy history and technical evidence remain separate.

## Evidence and assessments

Manual/document evidence uses a private content-addressed local object store (`APPSEC_EVIDENCE_DIRECTORY`) or the `S3Objects` interface with a configured S3-compatible client and private bucket. The S3 adapter requests server-side AES256 encryption. The local adapter uses mode 0700 directories and 0600 files. Both verify SHA-256 on read. Configure an encrypted private persistent volume in production; the default temporary path is only for development. Object keys contain no filename or content. No object is returned in list/report endpoints. Operators must sanitize manual documents; the system does not perform malware or secret-content inspection.

An evidence item records owner, collection/expiry/retention times, source run or object digest, review status and immutable content. Renewal creates a new version linked to the prior item. Separate review rows keep actor, comment, outcome and timestamp; a submitter cannot approve their own evidence. Renewal requests record due dates and comments. PostgreSQL triggers make assessment and review history append-only and restrict evidence-content changes. Object retention is recorded, but physical deletion is deliberately not automatic; legal hold and disposal need an operator policy.

Assessment judgments are `satisfied`, `partially_satisfied`, `unsatisfied`, `unknown`, `not_applicable` or `pending_review`. Effective outcome becomes `evidence_expired` at **exactly** `expires_at`, `pending_review` for unapproved evidence or `unknown` with none. The original judgment remains visible. Coverage reports show total requirements, applicable denominator (excluding not applicable), satisfied numerator, count by outcome and `certification_status: not_determined`. A null percentage means there are no applicable requirements. A technical pass is evidence, not a manual framework judgment or certification.

## Authorization and reporting

All framework, evidence, mapping and assessment API paths require organization authorization. Application and requirement references are checked in that organization before writes. Ordinary auditor memberships are read-only. Administrators can also grant a scoped auditor an application and exclusive expiry (`expires_at > now`); such an auditor must supply that application filter for lists and reports. Scoped auditors cannot read another application's evidence detail. Approval and modification use separate backend permissions.

The Compliance screen exposes framework overview/detail, mapping matrix, evidence library and review queue, gaps, expirations through reports, and assessment history. It includes loading, empty and error states, status filtering and bounded pagination. JSON, CSV and PDF exports cover coverage, controls, inventory, gaps, exceptions, expiry and an audit package. Exports distinguish technical evidence, manual assessments and undetermined certification. Large organization exports currently return one bounded page; a full archive exporter with pagination/manifest is future work. CSV/PDF contain metadata, never raw object content.

## Demonstration

```bash
.venv/bin/python scripts/demo-compliance.py
# Output: runs/compliance-demo.json
```

Observed offline synthetic result: one approved `django.hsts` evidence ID maps to SOC 2 CC6.1 and ISO 27001 A.8.9. Both manual judgments are partially satisfied. Coverage is 0 satisfied / 2 applicable; certification is not determined. The same digest is reused in both mappings. The demo does not register records in PostgreSQL.

For the hosted workflow after provisioning Docker, Keycloak and PostgreSQL:

```bash
bash scripts/local.sh
# Open http://localhost:4180 and choose Compliance.
# Register framework metadata, add requirement via POST /api/v1/orgs/{org}/compliance/frameworks/{id}/requirements.
# Map a control, submit evidence, sign in as a different approver to review it,
# and POST an assessment. Export reports from the dashboard.
```

Production owner migration and runtime grants:

```bash
python -m appsec.manage migrate
# As schema owner, apply deploy/runtime-grants.sql to appsec_runtime.
python -m appsec.manage verify
```

Use the production runbook for database URL, OIDC, TLS and backups. An S3-compatible deployment injects a configured client into the storage interface; automatic S3 client selection/wiring is not implemented. Keep bucket and encryption policies outside the repository.

## Verification and limitations

Before this change, 75 Python tests were discovered: 63 passed, 12 database skips. New unit tests exercise mapping justification, expiry boundary, denominator, input validation, object corruption and S3 verification, PDF generation, auditor scope and export formats. Current local results: **81 Python tests discovered, 66 passed, 15 PostgreSQL-dependent skipped**; Ruff, compilation and TypeScript/Vite production build passed. A disposable PostgreSQL integration test covers migration replay, two organizations, mapping, assessment and immutability. Run:

```bash
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/ruff check appsec tests scripts
npm --prefix web run build
bash scripts/test-postgres.sh
bash scripts/local.sh demo
```

The last two require a disposable Docker environment; Docker access is unavailable here. no live framework or certification claim is made. OPA is not installed in this session, so Rego checks are unverified here. Existing policy Rego source is unchanged. The minimal PDF exporter is metadata-only, capped at 300 rows on one page; long reports should use JSON/CSV. The dashboard has not been browser-tested here because the environment blocks listeners. Framework compliance mapping is advisory and never changes CI gates.
