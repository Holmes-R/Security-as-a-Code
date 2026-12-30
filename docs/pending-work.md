# Security-as-Code implementation backlog

Reviewed 29 December 2026 against main at `a1dc502`, version 1.0.0, migrations 001–013. This inventory compares the M1–M14 roadmap with repository entry points, release scripts, tests and milestone reports. It covers the current checkout. External branch rules, accounts, tenant settings and infrastructure require separate evidence.

## Verification from this review

| Check | Observed result |
|---|---|
| PostgreSQL 16, Python, real OPA and Gitleaks | 147/147 passed with a temporary TCP readiness probe. The unmodified runner had two early connection errors on an earlier run. |
| Rego | 10/10 passed. |
| TypeScript SDK and VS Code extension | 7/7 Node tests passed. |
| Operations browser suite | 5 passed, 1 failed in the policy editor. It uses synthetic API contracts. |
| Full Compose browser demo | Blocked before browser execution because localhost:8080 was already allocated. The dedicated demo project cleaned up its volumes. |
| Build and contract | Ruff, pip dependency check, SDK compilation, TypeScript/Vite, both production Docker image builds and release metadata check passed. The tracked OpenAPI snapshot matched all 141 current paths. |
| Restore | The two-container backup script matched its tenant, usage and schema checks. Attachment recovery and timed disaster recovery require separate evidence. |

## How to use these prompts

Each numbered block is a separate coding task. Use it with this shared instruction: inspect the named files and their callers, implement the change through the normal product entry point, preserve historical evaluator bundles and public contracts, use a new migration for schema changes, test on disposable data, and report commands, observed outcomes and remaining external prerequisites. Use the existing permissions, audit records and job queue. Run provider tests against local fixtures until a named sandbox is authorized. Update the corresponding runbook when behavior changes.

## Release blockers

### 1. Repair the policy editor regression and isolate the browser demo · M5/M7

Evidence: the operations browser suite fails at the valid-policy assertion in `web/tests/operations.spec.ts`. The snapshot shows an empty visual editor. The full Compose demo also assumes fixed ports 4180 and 8080. Its fresh project name protects data volumes but does not isolate host ports.

> Reproduce the YAML-to-visual synchronization failure in isolation and in the full Playwright suite. Inspect the editor's request payload, validation response, component remounts, accessible labels and fixture realism. Fix the identified cause, retaining comment preservation and invalid-input diagnostics. Test rapid edits, initial identity loading and switching organizations. Parameterize demo ports and propagate them through Keycloak issuer/redirects, gateway, browser base URL and readiness checks. Run the full-stack demo alongside an existing development stack and verify both survive independently.

### 2. Wire entitlements and usage accounting into product operations · M14

Evidence: `appsec/saas.py` defines consume, feature, gauge and storage helpers. Tests invoke them directly. The existing application, evaluation, AI and report modules have no calls to these helpers. A passing quota unit test does not verify the commercial behavior customers encounter.

> Inventory each advertised entitlement and billable metric and map it to its real API or worker transaction. Start with repository registration, successful run ingestion and replayed uploads. Apply lifecycle and quota checks consistently, record usage once, roll back on failure, and preserve self-hosted operation with SaaS disabled. Extend to users, evidence storage, AI, reports, integrations and APIs as specified in plan definitions. Test through HTTP and workers with duplicate requests, concurrency at the limit, suspension, downgrade, recovery and two tenants. Reconcile portal counts with persisted source records.

Follow-up 30 December 2026: wired existing audit/usage helpers into product authorization,
CI ingestion, scheduled observations, AI preflight, attachments/cloud snapshots, membership and
resource mutations, and report generation. Added tests/test_saas_operations.py. Ruff, compileall,
frontend TypeScript/Vite and release metadata passed; 6 boundary tests passed, 3 new DB tests
skipped. Regression excluding two hanging TestClient checks: 127 passed / 27 skipped. Docker socket
access denied; browser listener EPERM. No external provider calls. Task 2 remains open for HTTP/DB
concurrency, downgrade and recovery qualification, historical storage reconciliation and durable AI
reservations. See docs/milestone-14.md for commands, semantics and prerequisites.

### 3. Connect trusted policy distribution, CI and hosted history · M1/M7/M10

Evidence: the required Actions workflow runs v1 audit. Hosted ingestion accepts v2 snapshots. `scripts/integration-ci.sh` writes the advanced decision to a local file but uploads the saved legacy run. The local gate and hosted history can therefore describe different evaluations.

> Define a versioned v3 decision receipt referencing the pinned policy bundle, evaluator, commit, scope, evidence and exceptions. Implement authenticated, idempotent ingestion and replay, and display the authoritative receipt in run history. Extend the trusted CI example and posture schedules to consume the same published pin. Preserve v1/v2 replay and offline recovery. Test a fixture where v2 allows and a v3 freshness requirement blocks. CI, CLI replay, uploaded history and dashboard must agree on the v3 result. Document pin updates, required GitHub check configuration and a sandbox verification procedure.

### 4. Qualify release packaging and Kubernetes routing · M6/M14

Evidence: production Nginx points to api:8000. Plain manifests name the Service appsec-api and Helm names it using the release fullname. Compose success does not establish that Kubernetes DNS resolves that upstream.

> Configure the upstream from the actual deployment Service name in Helm and Kustomize while preserving Compose DNS. Validate non-root startup, writable temporary mounts, OIDC/TLS ingress, database migration credentials, runtime grants, worker probes and migration ordering. Install and upgrade two differently named Helm releases in disposable namespaces. Verify readiness, a signed-in API read, run ingestion and a worker job through ingress. Test image rollback against restored data. Pin release inputs and generate an SBOM, artifact checksums and a non-publishing release report.

### 5. Make full regression a required release check · M5/M6/M13/M14

Evidence: only the appsec policy workflow is tracked under .github/workflows. Local release, developer and SaaS check scripts cover different suites. Several checks can skip absent dependencies. Many M8–M14 browser behaviors have synthetic API coverage or no corresponding full-stack journey.

> Add trusted pull-request and release workflows for Python, all PostgreSQL migrations, OPA/Gitleaks, TypeScript/Vite, SDKs, editor extension, OpenAPI drift, browser tests and production images. Start from clean checkouts. In scripts/test-postgres.sh wait for a successful TCP query on the host-published port. The current in-container socket probe admitted two early connection errors during this review; a temporary TCP-readiness run passed all 147 tests. Discover missing tools before running mandatory jobs and report skips as incomplete qualification. Run the full hosted browser flow with production-shaped responses, including compliance, analytics, integrations, AI disabled/enabled, cloud, plugins and SaaS onboarding. Establish incremental Python static checking outside archived evaluator code. Keep remote publishing and provider writes separate. Archive redacted diagnostics and a commit-specific evidence matrix.

## Reliability and policy workflows

### 6. Qualify operational reliability, performance and recovery · M3/M4/M6

Evidence: jobs, leases, retries, audit history, monitoring templates and benchmark scripts exist. The analytics benchmark explicitly excludes database and HTTP latency. Production-readiness notes identify growing plan/finding state, partially process-local metrics and synchronous export.

> Benchmark PostgreSQL-backed API, dashboard, ingestion and workers with documented fixture size and concurrency. Measure p50/p95/p99, queue age, disk growth, exporter overhead and worker recovery. Bound or archive accumulated schedule findings/plans while retaining immutable links. Exercise cancellation, delayed providers, interrupted commits and competing workers. Run a restore and point-in-time recovery drill, retrieving an old run, its policy, evidence attachment and verification trail. Validate collector, Grafana and alert routing in staging. Publish measured recovery times, capacity, configuration and release thresholds.

### 7. Finish policy authoring and rollout · M7

Evidence: scalar visual edits, policy lifecycle, pinned bundles and single-repository simulation exist. The M7 report documents bounded simulation, manual evidence-capability attestations and missing structural editing/fleet distribution.

> Extend PolicyWorkspace and its resolver with schema-driven adding/removing of controls, selectors and evidence requirements, preserving unaffected YAML comments. Add reviewable multi-application simulation, pagination and per-control source attribution. Support staged distribution of an approved version with integrity and publisher verification, rollback via a new version, and offline pin recovery. Show stale or absent collector evidence explicitly. Test overlapping inheritance, concurrent publication, rollback and an interrupted rollout.

### 8. Finish evidence storage, framework content and exports · M8

Evidence: the S3 object class takes an injected client. The report writer slices to 300 rows and uses one PDF page. Large organization exports are bounded. Framework registration and evidence ownership already exist.

> Wire runtime-configured local and S3-compatible object storage into the API and worker. Test a private disposable bucket, digest validation, database-write failure after object upload, renewal and restore. Provide versioned framework reference imports with provenance and permitted content. Build complete paginated audit packages with a manifest, assessment history and evidence references; generate readable multipage PDF, CSV and JSON. Enforce the auditor's application and expiry on every page. Test more than 300 rows and shared evidence mapped to two frameworks. Reconcile all exported totals.

### 9. Complete analytics history and reporting · M9

Evidence: metrics and report templates exist. The M9 report identifies historical exception gaps, incomplete job/duration drill-down, limited trend coverage, saved-template editing/deletion gaps and per-repository/per-finding database queries.

> Add timestamped histories for metrics that currently have only current-state data. Extend trends and drill-downs across exceptions, jobs, evidence, remediation and compliance, with documented denominators and source links. Implement saved-template edit/delete and authorized scheduled delivery using the integration queue. Batch repeated authorization/data queries without broadening access. Benchmark real dashboard HTTP queries and exports at the documented data volume. Test permission revocation, historical-as-of results, pagination, empty cohorts and equivalence to source rows.

## Provider and product completion

### 10. Finish source-control, CI and ticket connectors · M10

Evidence: the provider matrix in docs/milestone-10.md distinguishes implemented status calls from missing remediation and synchronization operations.

> Reuse the existing approved Git change provider, connection registry and delivery queue. Implement the missing GitLab MR, Bitbucket PR and Azure DevOps PR operations with base-revision checks, explicit approval, retry reconciliation and verification against the actual merged revision. Finish inbound ticket status/assignment sync, configured Jira transitions and ServiceNow closure mappings. Keep the platform finding open until fresh evidence passes. Test ambiguous remote success and in-order/out-of-order delivery. Publish a capability matrix per provider and qualify each enabled capability in an authorized sandbox. Include a real Semgrep fixture run and distinguish deployed HTTP header evidence from static Django settings.

### 11. Finish identity provisioning and notifications · M6/M10/M14

> Connect persistent business events to the existing delivery queue for approvals, expiring evidence/exceptions, tenant invitations, usage alerts, support responses and reports. Add scoped subscriptions, user preferences, deduplication, opt-outs and retry history. Qualify Slack, Teams, mail and managed webhooks per connector. Extend enterprise identity beyond read-only group lookup with paginated SCIM provisioning/deprovisioning, explicit group-to-role mappings and SAML federation through the IdP. Verify access revocation for an existing session, retained audit history and isolated recipients with synthetic tenants.

### 12. Finish AI request reliability and advisory workflows · M11

Evidence: guarded advisory endpoints and mock-provider tests exist. The active implementation holds a DB connection during bounded provider requests. The M11 report calls out missing idempotency, richer impact summaries and source selection.

> Add a durable request ID, transactional quota reservation, bounded provider work outside the request's database transaction and recovery after interruption. Reconcile usage exactly once. Improve source selection, inheritance/conflict explanations, semantic policy diffs and scheduled summaries grounded in authorized records. Add retention controls for stored AI records. Test duplicate requests, stale permissions, invalid provider output and provider opt-out. Qualify one configured sandbox model and verify identical deterministic gate decisions with AI enabled and disabled.

### 13. Connect cloud collection to governance history · M12

> Extend the existing versioned imports with read-only collectors or customer-run exporters for the supported AWS, Azure, GCP and Kubernetes evidence categories. Add scheduled sync, scoped account identity, pagination, partial-collection handling and freshness checks. Link cloud assessments to compliance evidence and reconcile approved change references with the ticket provider. Support retirement and retention of old snapshots. Demonstrate two accounts with overlapping resource names, a partial inventory and a corrected configuration. Keep collector claims bounded to what each provider actually returned.

### 14. Finish SDK, plugin and IDE release qualification · M13

> Compare Python and TypeScript SDK methods with published OpenAPI operations and identify gaps in resource iteration, types, errors, token renewal and retry safety. Add real local hosted tests for both SDKs with user and repository identities. Exercise the installed VSIX in a disposable VS Code extension host. Complete the approved declarative plugin workflow with reviewed output import, publisher trust, version revocation and retention of idempotency records. Build and verify local wheel, npm and VSIX artifacts. Document compatibility and disabled/revoked behavior.

### 15. Complete sandbox subscription lifecycle · M14

Evidence: StripeTestBilling.change posts an internal organization/plan/revision payload to the subscriptions URL, including for cancellation, and expects subscription_id. The repository tests inject a transport. Treat a real Stripe sandbox contract as outstanding.

> Implement the named provider's documented test-mode customer, price and subscription lifecycle using its maintained client. Map customer, price, subscription and invoice IDs to tenants. Handle create, change, cancel, renew, failed payment, duplicate and out-of-order native webhook events. Use established provider signature verification and idempotency support. Add reconciliation after remote success followed by local failure. Run a test-mode-only end-to-end journey and prove the resulting entitlement changes using normal product routes from task 2. Preserve the deterministic mock for local development.

### 16. Complete tenant lifecycle, retention and admin operations · M8/M11/M12/M14

> Implement resumable tenant export, retention, legal hold and approved closure across PostgreSQL, attachments, cloud snapshots and AI records. Define how scoped deletions, backups, immutable audit references and replay obligations interact before introducing destructive operations. Test only on disposable tenants, including hold precedence, interruption and restore. Add previewable bulk plan-revision migration, cursor pagination for usage history, and scoped platform job retry/cancel through the existing job service. Document workspace scope explicitly and add workspace-level permissions only if sold as an isolation boundary.

### 17. Maintain a current release and capability matrix · M1–M14

> Consolidate implementation-status, production-readiness and milestone reports into a release-indexed matrix. For every control and integration list its entry point, supported scope, fixture test, real-service evidence, last verified commit, external owner and outstanding setup. Preserve historical reports. Add staging instructions for protected GitHub checks, trusted policy pins, IdP/TLS, managed PostgreSQL, object storage, monitoring and sandbox provider credentials. Separate sandbox qualification, self-hosted release and production billing promotion as explicit milestones.

### 18. Expand application controls from the original design · product scope decision

Evidence: the application evaluator catalog contains secrets.no_findings, semgrep.severity_threshold and django.hsts. The initial design also described dependency risk, administrator MFA, authorization defaults, rate limits, CORS/CSP and approved AI providers. The platform's own authentication and cloud catalog serve different purposes. These controls are expansion work if the original product scope is still required.

> Deliver one application control at a time. Begin with dependency findings imported from a trusted scan artifact. Add the control ID, evidence schema, scope, freshness rules, severity normalization, adapter, evaluator, UI explanation and CI replay fixtures. Demonstrate clean, violating, stale, incomplete and wrong-target reports. Repeat for administrator MFA using authorized IdP evidence, authorization and API controls using explicitly scoped configuration or authorized observations, and AI provider policy using approved gateway records. Publish a capability matrix showing which controls can be inspected, planned, changed and verified. Preserve historical evaluators and keep unsupported observations unknown.

## Suggested order

Start with 1–3. Run 4–6 before promoting a self-hosted release. Tasks 7–14 can be selected by the first customer's policy, compliance and provider needs. Complete 2, 11, 15 and 16 before onboarding paying customers. Keep 17 current as evidence arrives.

## SaaS concurrency and qualification follow-up

Task 2: existing product metering was already implemented at the start of this review.
Aligned CI upload locks with credential revocation (tenant before credential), rechecking
credential validity under lock before accepting evidence. Added a disposable PostgreSQL test
with four competing application registrations against the Community limit of three.
No schema, evaluator, offline CLI or API response contracts changed.

Tasks 2/5: check-saas.sh now includes product-operation tests, honors an explicitly supplied
APPSEC_TEST_DATABASE_URL, and exits 2 instead of reporting success when Docker/DB is unavailable.
Both database runners probe a successful SELECT 1 through the host TCP connection used by tests.
Readiness failures omit credentials and raw connection errors.

Commands observed in this follow-up:
- `.venv/bin/ruff check appsec tests scripts`: passed.
- `.venv/bin/python -m unittest tests.test_saas_operations -v`: 6 passed, 4 DB skips.
- `bash scripts/check-saas.sh`: exit 2, explicit incomplete qualification because no disposable
  DB URL or accessible Docker was available; compileall and lint passed before the check.
- Regression discovery excluding the two previously hanging TestClient contract checks:
  155 tests, 127 passed, 28 prerequisite skips. This is not a full regression qualification.
- `bash -n scripts/check-saas.sh scripts/test-postgres.sh` and `git diff --check`: passed.

Required external prerequisites: accessible disposable PostgreSQL (or Docker), then rerun
`bash scripts/check-saas.sh` and `bash scripts/test-postgres.sh` with `.venv/bin` on PATH.
The new concurrency case has not executed here. Downgrade/recovery, storage backfill, durable AI
reservations and full browser/provider qualification remain open. No live providers were called.

## Policy editor and isolated demo follow-up

Task 1, 30 December 2026: attempted the original failing test in isolation. Playwright could not
start Vite in this sandbox (listener EPERM), so the recorded valid-policy assertion failure itself
was not reproduced. Do not count this as acceptance completed.

Trace: textarea onChange updates source; a 250 ms effect posts {source} to /validate; the API
uses policy_management.parse and returns valid/policy/diagnostics; the component renders the
returned metadata/control scalars. The old fixture sent an incomplete min_seconds-only document
and returned valid for every input. The real parser rejects it at policy, line 2, column 1.
The fixture now invokes the real parser and patch_source using the project Python environment.
The developer-visible “Policy is valid.” assertion remains. Source-bound validation prevents old
policy data surviving validation errors; empty input resets diagnostics/pending state. Revision
checks prevent a delayed scalar patch from overwriting newer text. Organization keys already
remounted the workspace and remain unchanged.

Added browser coverage for delayed initial identity, initial empty state, invalid YAML, clearing,
organization switching, out-of-order validation, delayed patch versus newer YAML, and preservation
of a comment during a visual edit. Production API/evaluator contracts were unchanged.

Demo ports are APPSEC_WEB_PORT and APPSEC_IDENTITY_PORT (start defaults 4180/8080; demo defaults
4181/8081). local-config.py generates separate realm and OAuth files. Compose propagates ports to
Keycloak hostname, API issuer/public origin, gateway mappings and configuration; readiness and
Playwright use the selected URL. Demo always selects a fresh project and the checked-in Compose
file; cleanup targets only that project. Cookie names are port-specific. Existing development
realm files/volumes are never rewritten by demo configuration generation.

Commands/results:
- Original isolated Playwright test and complete operations suite: blocked at webServer startup.
- `npm --prefix web run build`: TypeScript/Vite passed (39 modules).
- Explicit TypeScript check of operations.spec.ts and policy-contract.ts: passed.
- Playwright `--list`: eight operations tests discovered; discovery is not browser execution.
- `python -m unittest tests.test_local_config tests.test_policy_management -v` using .venv:
  19 tests: 16 passed, 3 skipped for disposable PostgreSQL.
- `.venv/bin/ruff check appsec tests scripts`, `bash -n scripts/local.sh`,
  `docker compose config --quiet`, and `git diff --check`: passed.
- Real Python parser rejected the old fixture and accepted the new policy; patch_source changed
  3600 to 7200 while preserving the entire remaining source, including the comment.
- `bash scripts/local.sh demo`: blocked by Docker socket permission denied.

Acceptance still requires a Docker-enabled host with browser listener permission:
`bash scripts/local.sh start`, then
`APPSEC_WEB_PORT=14180 APPSEC_IDENTITY_PORT=18080 bash scripts/local.sh demo`.
Run the eight-test operations suite, verify the original development project's container IDs and
volume mounts before/after, and confirm its readiness URL remains healthy. No existing stack was
stopped here. No live identity/provider settings were changed.

Task 2 entitlement trace: see docs/entitlement-boundaries.md for all 13 advertised entitlements,
operation paths, transaction boundaries, event keys and exclusions. Existing seat role changes
now bypass new-seat gauge allocation after downgrade. Added HTTP duplicate-ingestion, final-slot
race and customer usage reconciliation tests with per-request PostgreSQL connections. Observed:
`.venv/bin/python -m unittest tests.test_saas_operations -v`: 7 passed, 6 skipped;
`.venv/bin/ruff check appsec tests scripts`: passed after import ordering fix;
`bash scripts/check-saas.sh`: prerequisite failure (exit 2), Docker socket denied.
Acceptance remains open until these HTTP/database tests execute. Durable request identities for
AI/ad-hoc reports/cloud evaluation, historical storage reconciliation and provider-side cost
recovery remain outstanding; current event deduplication must not be described as complete
end-to-end retry accounting. No live providers used.


Task 3 follow-up: implemented opt-in v3 decision receipts, repository-authorized immutable pin
registrations (migration 014), local receipt replay, authoritative CI receipt upload, scheduled
active-pin collection and run-detail receipt display. Existing v1/v2 evaluator bytes are unchanged.
The Actions gate now collects through the trusted base-checkout pin and retains the receipt.
See docs/decision-receipts.md for trust boundaries, exact commands and remaining prerequisites.

Observed commands: `.venv/bin/python -m unittest tests.test_receipts tests.test_policy_management -v`
(17 passed, 4 DB skips); `PYTHONPATH=. .venv/bin/python scripts/demo-receipt.py` (legacy allow,
receipt block); `scripts/integration-ci.sh` with the generated fixture and `appsec policy
replay-receipt` both exited 1 with “evidence stale: trusted maximum age exceeded”. Ruff, compileall,
frontend TypeScript/Vite and diff checks passed. Regression excluding the two previously hanging
TestClient checks: 164 tests, 133 passed, 31 prerequisite skips. Hosted duplicate/conflict/commit
checks, migration 014, browser receipt display and live scheduled ingestion require disposable
PostgreSQL/browser/Docker access; those checks are not established here. GitHub required-workflow
administration and a real Gitleaks PR run remain external prerequisites. Pin retirement and
collector timestamp provenance beyond the trusted source-run instant remain limitations.
