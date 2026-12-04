# Milestone 6 production readiness report

## Latest expanded implementation

The [Milestone 6 completion report](milestone-6.md) supersedes the earlier verification counts below: **49 Python tests passed, nine DB tests skipped; ten Rego tests passed; Ruff, compilation and TypeScript/Vite build passed.** Invitations, application restrictions, administration/audit/job screens, migration 005, OTLP integration and Grafana configuration are now implemented. Docker permission denial and listener EPERM prevent local migration/restore and browser certification. Production release remains conditional. See the completion report for exact commands, limits and the full changed-file inventory.

The remainder records the initial reliability foundation and its earlier verification; statements about missing OTLP integration and unresolved Ruff diagnostics are superseded by this follow-up.

**Status: implementation delivered; production release remains conditional on disposable-database, deployment and load verification.** This report does not upgrade Milestone 5's historical local verification into a claim that the new production modules have been integration-certified.

## Baseline inspected and preserved

Before editing, reviewed `docs/architecture.md`, `docs/implementation-status.md`, `docs/testing.md` (the Milestone 5 verification report), the hosted API, evaluator, worker, migrations, React dashboard, Compose and existing tests. Milestone 5 recorded all 38 Python tests, ten Rego tests and both browser flows passing on its earlier disposable environment. Its uncommitted work was present and preserved. In this turn, initial tests had missing-tool/database skips; retained OPA/Gitleaks binaries were subsequently found and used.

The v1/v2 CLI commands, evidence and run formats remain compatible. Files included in the evaluator bundle digest (`core.py`, `milestone2.py`, `catalog.py`) were not changed. New scheduled-observation metadata does not change the nested v2 run contract. The Gitleaks adapter now captures JSON through a Linux anonymous memfd because the retained binary returned no JSON when writing `/dev/stdout` to a pipe in this sandbox. Strict report validation remains; native matched data is neither persisted nor logged. Real clean/finding fresh/replay tests pass with the new capture.

## Capability and evidence matrix

| Module | Implemented | Verified here / remaining verification |
| --- | --- | --- |
| Typed configuration | Frozen typed settings, four environments, startup validation, immutable process settings, mounted/ref/env secret providers, production HTTPS/TLS/IdP/registry checks | Unit tests pass; production process/container startup unverified |
| IAM | Platform admin, organization admin, security engineer, developer, auditor; legacy admin/manager/approver retained; centralized permissions; expiring repo-scoped service identities | Role/token tests pass; new SQL/API permissions and expiry tests require PostgreSQL |
| Business audit | Transactional policy publication/version modification, exceptions/reviews, remediation/configuration/membership changes, CI evaluation and job lifecycle; scoped cursor export; immutable trigger; structural redaction | Redaction tests pass; transactional database/export tests unverified |
| Jobs | Durable SQL queue, exponential backoff, bounded attempts/timeouts, child process isolation, leases and commit fences, deduplication, dead letters, cancellation/retry APIs, per-worker heartbeat and graceful stop | Backoff/fencing tests pass; real hung child killed locally; durable SQL concurrency/recovery tests unverified |
| Database | Forward/checksummed version 004 migration, explicit transactions, bounded API connection pool, indexed summaries, cursor history API, bounded list endpoints, operational retention and backup/restore runbooks | Pool/failure/cursor tests pass; migration/index/restore and real PostgreSQL load unverified |
| Observability | JSON logs, generated correlation IDs, W3C trace propagation, live/ready checks, authorized metrics, durable evaluation/job counters, redacted error/span collector bridges | Local ASGI/log/redaction tests and measurements pass; external collectors/monitoring not integrated live |
| Packaging | Separate multi-stage production images, non-root users, exact Python locks/npm integrity lock, immutable release image launcher, read-only filesystems/caps/resource limits, separate migration/runtime credentials, stop grace periods | TypeScript/Vite build and Compose/shell validation pass; Docker image builds and deployment unverified |
| Performance | Generated workload harness, real local evaluation and ASGI timings, optional generated SQL/API/queue workload with query plans | Local results recorded; database/dashboard/dispatcher throughput measurements outstanding |

Implementation files: `appsec/config.py`, `iam.py`, `audit.py`, `database.py`, `migrations.py`, `jobs.py`, `job_runner.py`, `telemetry.py`, `operations_api.py`, `manage.py`, worker/hosted integration, and `migrations/004_operations.sql`.

## Observed verification

Exact commands used (scanner path refers to retained local Milestone 5 tools):

```bash
PATH="/tmp/m5tools:$PATH" .venv/bin/python -m unittest discover -s tests -v
/tmp/m5tools/opa test appsec/policy.rego tests/policy_test.rego
.venv/bin/pip check
python3 -m compileall -q appsec tests scripts
npm --prefix web run build
bash -n scripts/production.sh scripts/release-check.sh scripts/test-postgres.sh
PYTHONPATH=. .venv/bin/python scripts/benchmark.py --samples 500
bash scripts/test-postgres.sh
```

- Python: **51 tests, 43 passed, eight PostgreSQL-dependent tests skipped**. The full discovered suite was invoked, not just new unit tests. New tests cover production fail-closed settings, secret traversal/symlink handling, roles, redaction, cursors, pool capacity/reuse/rollback/failure, exponential backoff, expired/cancelled fencing, timeout process-group termination and a real sleeping-child termination. PostgreSQL tests are included for migrations/checksums, queue dedup/retry/dead letters, auditor restrictions, scoped exports, service expiry and pagination.
- Rego: **10/10 passed**. Real Gitleaks and OPA fresh/replay checks passed, including synthetic-value non-disclosure. Offline replay still succeeds while network connections are disabled.
- `pip check`, Python compilation, TypeScript/Vite build and shell checks passed. Production Compose parsed with inert required-variable placeholders; no secret values were printed. Production Dockerfiles were not built.
- New operational modules and tests pass the configured Ruff checks. Repository-wide Ruff still reports **138 legacy/touched-area diagnostics**, including framework dependency defaults and import/style issues (Milestone 5 reported 141). No evaluator-digest source was reformatted to suppress those diagnostics.
- The disposable PostgreSQL command failed immediately with permission denied on `/var/run/docker.sock`. Network downloads also failed DNS resolution. The SQL migration, new real-DB API behavior, full browser stack, backup/restore drill and production images cannot be claimed verified in this turn. Milestone 5's prior successful checks are historical evidence only.
- Generated local performance results are in [performance.md](performance.md) and [performance-results.json](performance-results.json). No dashboard SQL or durable worker throughput number is claimed without a database.

## Authorization and operational semantics

| Role | Read/export | Request exception | Policy/repo/job management | Approve another person's request/plan | Membership administration |
| --- | --- | --- | --- | --- | --- |
| developer | yes | yes | no | no | no |
| auditor | yes | no | no | no | no |
| security_engineer | yes | yes | yes | yes | no |
| organization_admin | yes | yes | yes | yes | own organization |
| platform_admin | all organizations | yes | yes | yes | all organizations |

Legacy roles retain their former powers. Organization membership cannot grant platform administration; a privileged operator bootstrap grants/revokes it and audits the action. Self-approval remains prohibited. Service identities authorize only sanitized CI run upload for their registered repository; expiry is exclusive at `expires_at`, and existing rotation/revocation continue to apply. They cannot call user-management, policy or remediation APIs. The dashboard recognizes new roles and removes auditor mutation controls; API enforcement is authoritative.

Run summaries are indexed on repository, gate and timestamp/ID. `/repositories/{repo}/run-history` uses opaque keyset cursors and scope checks on every page. Existing paginated offset history remains compatible. Audit history/export uses an increasing audit-ID cursor; scoped reads and exports use the same organization membership checks. Audit does not copy native reports, request/exception reasons, secrets, diffs or arbitrary exception messages. Human-authored policy/exception metadata and existing review artifacts are not a general DLP system.

Ordinary job failures retry with persisted exponential backoff. Dead letters block replacement jobs for that schedule until an authorized retry. Cancellation is fenced at transaction completion, and committed results cannot be undone. The worker does not open or merge PRs automatically; existing exact-plan approval/publish semantics remain. Collector outages still produce UNKNOWN/evidence-loss records, independently of infrastructure job retries. Only passing matching merged-revision verification closes findings.

## Remaining release requirements

1. Run `scripts/release-check.sh` and the optional database benchmark on a disposable Docker-enabled host with the **new** migration and dependencies. Verify migration adoption/checksum rejection, multi-worker contention, connection loss during commit, cancellation/lease recovery, dead-letter retries and tenant authorization against PostgreSQL. Upgrade and benchmark production-sized copies in staging before migration 004's index backfill.
2. Build and test the Python 3.12 production images. Exact Python versions were selected from locally available installed distributions; clean wheel resolution and runtime compatibility for every release architecture remain CI requirements. Python pins lack artifact hashes; approve a wheelhouse, SBOM/vulnerability scan and immutable image digest before promotion. Docker defaults use mutable base tags unless the documented digest build arguments are supplied.
3. Establish real API/dashboard/queue p95/p99 targets and measure TLS/IdP/Git latency, concurrent uploads, worker resource limits and database disk growth. The single-machine compute benchmark does not establish a supported production capacity.
4. Configure external OIDC, TLS ingress, trusted CA, repository integrations/short-lived tokens, projected secret rotation, monitoring/authenticated metrics collection, error/span bridges and alert routing. Cloud secret SDK adapters, native OTLP/Sentry exporters and managed-service provisioning are not bundled.
5. Perform an encrypted backup/PITR and restore/readback/replay drill with a measured RPO/RTO. Immutable evidence/audit retention defaults to indefinite; tenant deletion/legal-hold/archive workflows need an administrator-approved design. Operational job/delivery retention is implemented, but full history is not silently purged.
6. Resolve or explicitly accept remaining lint diagnostics and previously documented live GitHub Actions/GitHub provider/Semgrep/deployed-header verification gaps. No external provider writes or live production deployment occurred here.

These are material limits, not permission requests. The implemented production controls are reviewable, but this report deliberately does not certify the deployment as production-ready without those checks.

## Exact startup instructions

The complete ordered commands, external file requirements, role grants, administrator bootstrap and shutdown procedure are in [production-deployment.md](production-deployment.md). After provisioning the required protected settings:

```bash
set -a
source /etc/appsec/production.env
set +a
bash scripts/production.sh migrate
PGSERVICEFILE=/etc/appsec/pg_service.conf PGSERVICE=appsec_migration \
  psql -v ON_ERROR_STOP=1 -f deploy/runtime-grants.sql
docker compose -f compose.production.yaml --profile migration run --rm migrate \
  python -m appsec.manage grant-platform --subject YOUR_OIDC_SUBJECT
bash scripts/production.sh start
```

Open the configured HTTPS **PUBLIC_URL**. The local development command remains `bash scripts/local.sh`, with the dashboard at http://localhost:4180. Local CLI evaluation/replay remains independent of hosted availability.
