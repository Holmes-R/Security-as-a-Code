# Milestone 6 — Production readiness and platform reliability

Delivered in the repository; no GitHub push, commit, external provider write, or production deployment was performed. **Release readiness remains conditional.** The new PostgreSQL migration and production deployment need verification on a disposable Docker-enabled host.

## Review and implementation plan

Reviewed README, the docs directory, prior milestone reports, SQL migrations, API/worker/evaluator boundaries, frontend and regression tests. No root AGENTS.md was present; the supplied project instructions were applied. The Milestone 5 verification is retained in `docs/testing.md`. The existing Milestone 6 reliability foundation was reused rather than replaced.

The initial regression run discovered 51 tests: 43 passed and eight database cases skipped. Ruff reported 138 diagnostics. Plan executed: clean confirmed diagnostics without changing historical evaluator bytes; add missing administration and audit functionality; expose operational screens; add monitoring integration and tests; run available regression/build/performance checks; record blocked verification accurately.

## Implemented capabilities

- Four typed environments, startup checks, external mounted/reference secret interfaces, immutable process configuration and separate production packaging remain in place.
- Central permissions retain legacy roles and include platform/organization administrator, security engineer, developer, approver and auditor. Repository credentials remain restricted to CI upload. Application restrictions now intersect organization permissions for every repository operation and application listing. They never grant additional organization powers. Administrators retain recovery access. No restriction row preserves historical behavior.
- Organization onboarding uses the existing server-enforced platform check in staging/production. Administration screens support member role assignment, subject-bound invitations, application restrictions and repository credential creation/rotation/revocation. Invitation acceptance rechecks the inviter's current authority, rejects expiry at `now >= expires_at`, and is idempotent. An old invitation cannot overwrite a current membership. No email is sent; provision the user in Keycloak, obtain its subject and deliver onboarding instructions through an approved channel.
- Migration 005 adds invitations, application restrictions, audit outcome and before/after references, and action-filter indexing. Prior migration bytes remain unchanged. Audit remains append-only, transactionally coupled to successful business changes, with cursor filtering/export. Membership and policy changes carry prior/new references; unavailable historical references remain null, not fabricated. API denial/error events remain in structured operational logs rather than transactional business history.
- Durable jobs, retries/backoff, process timeouts, fencing, cancellation, recovery and heartbeats are reused. A jobs screen exposes status, attempts, cancellation and dead-letter retry; permission checks remain server-side.
- Pooling, checksummed migrations, keyset run history, retention and bounded recent schedule state are reused. The restore drill now uses a uniquely named disposable database and cleans it up; the full local demo invokes the drill after browser tests.
- The existing JSON span bridge remains compatible. `APPSEC_OTLP_ENDPOINT` additionally sends sanitized OTLP/HTTP JSON spans to an OpenTelemetry collector. Database transaction duration is measured. A collector configuration and importable Grafana dashboard cover API latency/errors, evaluation duration, queue depth, failed jobs and worker health. This is a minimal direct OTLP integration, not full OpenTelemetry SDK auto-instrumentation.
- Shared frontend API transport and separate administration components reduce duplication. New screens include loading, empty, error, unauthorized and paging states. Existing CLI/run/evidence contracts are unchanged.
- `scripts/quality.sh` establishes repeatable lint, compilation, regression, Rego and TypeScript/build checks. Ruff is clean under explicit checked-in configuration. Evaluator files have narrowly documented compatibility exclusions; their contents are unchanged. Broad exception catches remain only at annotated sanitizing trust boundaries.

## Verification actually performed

```bash
PATH="/tmp/m5tools:$PATH" bash scripts/quality.sh
.venv/bin/pip check
bash -n scripts/*.sh
PYTHONPATH=. .venv/bin/python scripts/benchmark.py --samples 500
bash scripts/test-postgres.sh
(cd web && npx playwright test --config playwright.operations.config.ts)
git diff --exit-code -- appsec/core.py appsec/milestone2.py appsec/catalog.py
```

| Check | Observed result |
|---|---|
| Python regression | 58 discovered; 49 passed, nine PostgreSQL-dependent skipped |
| Rego | 10/10 passed |
| Ruff | All checks passed under the checked-in rules and compatibility exclusions |
| Python compilation / shell syntax / installed dependencies | Passed |
| TypeScript and Vite production build | Passed |
| Historical evaluator source comparison | No differences |
| PostgreSQL integration / migration / restore | Blocked: permission denied on Docker socket; not a pass |
| New Playwright contract UI tests | Added; execution blocked because Vite could not bind port 5178 (`EPERM`) |
| Existing full Keycloak browser demo / production images | Not run successfully in this environment; requires Docker and listeners |

Tests cover typed invitation validation, cross-user acceptance, exact expiry boundary, retry idempotence, revoked inviter permissions, application restriction denial, OTLP sanitization and OpenAPI schemas. An optional real-PostgreSQL test exercises migration reapplication/checksums, invitation acceptance and immutable audit. Browser contract tests use synthetic intercepted responses and do not replace database/Keycloak end-to-end tests.

The generated 500-sample follow-up measured evaluation median **0.178 ms**, p95 **0.188 ms**; ASGI liveness median **0.724 ms**, p95 **1.113 ms**; four-thread collector/evaluator throughput **941 tasks/s**. Raw results: `performance-followup.json`. These are compute/in-process measurements, not network/database throughput or production capacity. Database history/dashboard latency, durable queue contention and restore RPO/RTO remain unmeasured.

## Startup and demonstration

```bash
# From repository root; Docker Compose, Python, Node and local tools are required.
python3 -m venv .venv
.venv/bin/pip install -e '.[web,test-web]'
npm --prefix web ci
bash scripts/install-tools.sh
export PATH="$PWD/.venv/bin:$PWD/.tools:$PATH"
bash scripts/local.sh
# Open http://localhost:4180; local-only admin / local-admin.
# Administration: invite a provisioned Keycloak subject and assign a role.
# Applications → View runs → Administration: manage the repository service identity.
# Audit log: filter membership.changed and export a page.
# Background jobs: inspect scheduled work and retry a dead letter.

# Disposable full demo, browser flows and restore/readback drill:
bash scripts/local.sh demo
# Synthetic UI tests on a separate local Vite server:
(cd web && npx playwright test --config playwright.operations.config.ts)
# Full release checks, including new SQL migration and production images:
bash scripts/release-check.sh
```

For production follow `production-deployment.md`: provision external PostgreSQL, TLS/Keycloak and secret mounts, publish approved immutable images, run migrations with the schema owner, reapply `deploy/runtime-grants.sql`, bootstrap the platform administrator, then start the API/worker/gateway. The development passwords, local provider and HTTP realm are not production configuration.

## Remaining limitations and next milestone readiness

Production promotion is blocked until new SQL/API isolation, concurrent uploads and worker recovery, backup restoration, large-history queries and image startup pass on a disposable host. Historical Milestone 5 successes do not certify migration 005. OTLP/Grafana configuration is checked in but has not been validated against live collectors. Metrics are partly process-local; collect each process or deploy an aggregation solution before relying on fleet latency/error rates. Direct OTLP export is synchronous with a one-second timeout and no durable delivery; it can add latency. Use an internal protected collector and test overhead.

Application restrictions affect repository access and application listings; organization policy/audit visibility follows organization membership. Invitations are subject-bound, not email discovery or SCIM. The administration UI is functional but awaits browser verification; service lists are currently the first bounded 50 records. Python is not comprehensively statically typed; typed new API models and frontend type checking do not imply a clean project-wide Python type-checker run. Full SDK tracing, production load/SLO certification, vulnerability scans and live GitHub/Semgrep/provider verification remain release work. Findings/plans retained in schedule state can still grow even though recent observations are bounded.

The code is ready for staging qualification and further milestone development, **not an unconditional production sign-off**. Preserve the archived evaluator bundle for replay. See `milestone-6-files.txt` for every changed/created file in this follow-up.

Suggested commit message:

```text
feat(platform): complete milestone 6 administration and reliability hardening

Add scoped application access, subject-bound invitations, audit references,
operational dashboards and OTLP integration. Resolve Ruff diagnostics while
preserving evaluator bundles; add quality checks and qualification reports.
```
