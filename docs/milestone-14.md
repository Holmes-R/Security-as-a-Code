# Milestone 14 — SaaS commercialization and enterprise deployment


## Follow-up verification — 30 December 2026

This section supersedes the readiness claims below. The original implementation is present,
but **commercial release qualification is incomplete**. The earlier demo inserted a synthetic
verification event; it did not prove remediation or the complete 17-step workflow.

### Changes in this revision

Reused migration 013, tenant/plan APIs, existing portals, audit events, usage ledger and evaluator.
No public request/response schema, migration, or historical evaluator bundle changed.

- Authorized product access enforces lifecycle; writes lock the tenant before mutation. Closed
  tenants cannot access product routes. Suspended/expired/past-due tenants retain product reads;
  customer billing/export remains available for recovery. Legacy organization creation directs
  SaaS users to provisioning/signup. SaaS-disabled behavior remains unchanged.
- Successful audit events meter evaluations, AI requests, reports and integration activity in
  the caller transaction. Application, membership, framework, integration and template mutations
  enforce current-row gauges. Tenant locking serializes quota checks.
- CI evaluation usage and sanitized run bytes use the internal repository/run identity, so an
  identical retry does not add these amounts. Scheduled observations use the same convention;
  the worker checks tenant lifecycle before contacting its Git provider.
- API usage counts successful authorized product HTTP transactions once per organization using
  a server-generated request identity. Failures roll back accounting; administrative recovery,
  public endpoints, offline evaluation and background invocations are excluded. This is not a
  count of all network requests.
- Attachment content, cloud snapshots and sanitized runs are metered at persistence boundaries.
  AI quota is checked before provider invocation. Evidence submissions/renewals respect the
  organization's retention interval measured from collection time. Existing data is not deleted.
- Scheduled reports meter only a newly inserted report; downloading a saved report is not a new
  report. On-demand compliance report generation counts each successful request.
- Production web routing accepts APPSEC_API_UPSTREAM, default api:8000 for Compose;
  plain Kubernetes sets appsec-api:8000 and Helm uses the release-specific Service name.
  Generated Nginx configuration, pid and temporary files live in /tmp with a writable mount.
- The synthetic SaaS demo now uses normal CI ingestion twice and the compliance report service.
  It explicitly labels remediation verification unexercised instead of inserting a false event.
  It requires APPSEC_TEST_DATABASE_URL, with no production-database fallback.

### Commands and observed outcomes

| Command/check | Observation in this session |
| --- | --- |
| `.venv/bin/ruff check appsec tests scripts` | Passed after import fixes |
| `.venv/bin/python -m compileall -q appsec tests scripts` | Passed |
| `.venv/bin/python -m unittest tests.test_saas_operations -v` | 6 passed, 3 database cases skipped |
| `.venv/bin/python -m unittest discover -s tests -v` | Hung at existing TestClient SaaS test; interrupted |
| Discovery excluding the two TestClient contract tests | 154 run: 127 passed, 27 skipped; not full qualification |
| `npm --prefix web run build` | TypeScript passed; Vite built 39 modules |
| `.venv/bin/python scripts/release.py check` | Passed: version 1.0.0, migration 013 |
| `.venv/bin/python scripts/export-api.py` | No generated contract changes |
| `sh -n deploy/web-start.sh`; Kubernetes YAML parsing | Passed; no image/cluster startup established |
| `git diff --check` | Passed |
| `docker ps` | Docker socket permission denied |
| `cd web && npx playwright test --config playwright.operations.config.ts --grep 'policy YAML'` | Vite could not bind listener: EPERM |

### Required next verification and remaining limitations

Run `bash scripts/test-postgres.sh` in a Docker-enabled disposable environment, followed by
`APPSEC_TEST_DATABASE_URL=... bash scripts/check-saas.sh`, `bash scripts/verify-backup.sh`,
`bash scripts/local.sh demo`, and image/Helm install and upgrade tests. The new DB cases cover
product quota rollback, upload retry accounting, suspension, HTTP enforcement and tenant isolation;
they were not executed here. Concurrent quota-limit, downgrade/recovery and complete onboarding
browser journeys still require qualification. OPA/Gitleaks were unavailable in this session.

Historical evidence bytes are not automatically backfilled on enrollment. Object-store writes
are not transactional with PostgreSQL; a later DB failure can leave unreferenced content needing
reconciliation. AI provider calls still hold a transaction; durable reservation/recovery remains
backlog work. Retention settings do not implement legal-hold-aware deletion. Usage alerts and
invitations do not send external communications. Policy-template gauges count registered plugin
versions rather than template use. Workspaces remain organization metadata, not isolation scopes.

The supported configurable billing protocol is the sandbox-gateway contract, with a deterministic
mock for local tests. The legacy stripe-test class does **not** implement native Stripe subscription
or webhook contracts; do not point it at Stripe or treat its injected-transport tests as sandbox
qualification. Real provider credentials, native lifecycle reconciliation and sandbox evidence are
outstanding. Kubernetes/Helm changes require actual non-root startup, ingress, identity, migration,
worker and restore checks. No payments, external messages, resources or releases were created.

### Startup

```bash
export APPSEC_SAAS_ENABLED=true
export APPSEC_BILLING_PROVIDER=mock
bash scripts/local.sh
# http://localhost:4180 — local admin / local-admin
# Existing organizations require platform-admin provisioning through the SaaS API.
# New identities may use the welcome/signup workflow.
```

Production requires external OIDC/TLS, managed PostgreSQL and migration/runtime credentials,
a configured sandbox gateway and webhook secret, private object storage, monitoring and tested
recovery. API and workers must share APPSEC_SAAS_ENABLED and tenant configuration. Do not onboard
paying customers based on this report alone.


## Summary

Milestone 14 extends the existing multi-tenant Security-as-Code application into a deployable SaaS
product and a self-hosted enterprise distribution. The deterministic evaluator, policy engine,
evidence contracts and historical run formats are unchanged. The commercial layer is additive:
tenant lifecycle, versioned plans and entitlements, idempotent usage accounting, a sandbox billing
provider, customer and platform administration portals, Kubernetes/Helm packaging and release
engineering.

No real payment was processed, no paid infrastructure was provisioned, no release was published and
no external communication was sent. The work is present in the working tree and was not pushed.

## Phase 1 — Tenant lifecycle

- Self-service signup (`POST /api/v1/saas/signup`) creates an organization, the first
  `organization_admin` membership, a workspace and a trial/active tenant in one transaction.
  Idempotency is scoped to subject + `Idempotency-Key`, checked against normalized content, and one
  active self-service organization per identity is enforced.
- Platform administrators can provision an existing organization
  (`POST /api/v1/saas/platform/tenants/{org}/provision`).
- Workspaces are metadata scopes inside the organization (`saas_workspaces`). Authorization remains
  organization-level; the response states this explicitly.
- Trial end, lifecycle (`active`, `suspended`, `closure_requested`, `closed`) and payment status
  (`active`, `trialing`, `past_due`, `canceled`) are stored on `saas_tenants`.
- Organization settings update display name, retention and support contact. Retention cannot exceed
  the plan entitlement.
- Data export is paged by section and excludes credentials and object bodies.
- Account closure is a request first. A platform administrator cannot close a tenant until the
  customer has requested closure; closure does not delete data immediately.
- The customer profile exposes onboarding flags for first application, first policy and first
  evaluation. The welcome panel drives signup from a user with no membership.

## Phase 2 — Subscription management

Plans are stored centrally in `saas_plans(key, revision, body)` and are immutable per revision.
Migration 013 seeds Community, Professional, Business and Enterprise. No price is hardcoded:
`price_reference` is an optional operator reference. Entitlements cover applications, users,
evaluations, policy templates, evidence bytes, frameworks, integrations, AI requests, retention,
enterprise identity, reports, API requests and integration activity. A strict Pydantic model rejects
unknown or negative entitlements.

Existing tenants pin a plan revision. Publishing a new revision does not silently change existing
subscriptions; an explicit subscription change or billing event applies it.

## Phase 3 — Usage metering

`saas_usage` is append-only and keyed by `(org, metric, event_key)`. Replaying the same event with
the same amount is a no-op; a different amount is a 409 conflict. Counters are summed per UTC
calendar month; gauges are derived from current domain rows. Quota checks return 429 before the
event is recorded. Crossing 80 % of a limit writes one `saas_notifications` row per tenant/period/
metric. Usage history is paged.

## Phase 4 — Billing

`appsec/billing.py` defines a provider protocol and three implementations:

- `mock` — deterministic sandbox, always `test_only`.
- `sandbox-gateway` — operator-configured HTTPS gateway with an idempotency key.
- `stripe-test` — rejects any key that does not start with `sk_test_`, so a live key cannot be used.

Webhooks are HMAC-verified with a five-minute timestamp window and a 64 KB body bound. Events are
immutable, deduplicated by event ID and fingerprinted by content. Sequence numbers prevent stale
events from overwriting newer subscription state. Invoices are recorded, including `open` invoices
for failed payments; a `past_due` status makes the tenant read-only for paid features. Subscription
commands are idempotent per tenant + key.

Startup validation refuses the mock provider outside development, requires HTTPS billing endpoints
without embedded credentials, and requires a webhook secret when SaaS is enabled.

## Phase 5 — Customer administration portal

`web/src/SaaS.tsx` adds a Customer portal with sections:

- Overview: plan, lifecycle, payment status, trial, onboarding checklist, entitlements, workspaces,
  closure state.
- Usage: counters, gauges, near-quota notifications and paged history.
- Billing: plan change/cancel, sandbox invoices and plan catalog.
- Settings: display name, retention, support contact, closure request.
- Support: create and list cases.
- Export: paged section export with a direct JSON link.

Loading, empty, error and unauthorized states are implemented. The portal is only rendered for
organization administrators and platform administrators.

## Phase 6 — Platform administration portal

The Platform admin screen (platform administrator only) provides:

- Aggregate health: database reachability, jobs by status, open support, incidents, current usage.
- Tenant list with lifecycle inspection and audited state changes.
- Per-tenant detail: plan, entitlements, usage, invoices and open support count.
- Aggregate usage by metric and tenants by plan.
- Durable jobs across repositories.
- Support case review.
- Incident recording.
- Immutable plan revision publication.

Every administrative read and write records an audit event. Access is gated by
`platform_administrators` through the existing `iam.platform_admin` check.

## Phase 7 — Deployment options

Hosted SaaS and self-hosted enterprise share the same images and migrations.

- `deploy/kubernetes/` contains a complete manifest set: namespace/config, API deployment with
  readiness/liveness/startup probes, HPA, PDB, ServiceAccount, worker deployment, web deployment,
  ingress, NetworkPolicy and a migration Job. Images run non-root with a read-only root filesystem.
- `deploy/helm/appsec/` contains a Helm chart with API/web/worker deployments, config/secret,
  ingress, HPA, PDB, NetworkPolicy and a pre-install/pre-upgrade migration hook.
- External PostgreSQL, external OIDC and projected secrets are required in staging/production.
  Development Compose remains separate.
- Offline policy bundles and the offline CLI are unchanged.
- Upgrade and rollback procedures are in `docs/runbooks/upgrade-rollback.md`.

## Phase 8 — Release engineering

- `VERSION` is the platform version (`1.0.0`) and is checked against `pyproject.toml`,
  `web/package.json` and the Helm chart.
- `scripts/release.py` provides `check`, `changelog`, `sbom`, `checksums` and `prepare`.
- `scripts/release.py sbom` writes a CycloneDX 1.5 SBOM from the Python lockfiles and the production
  npm tree, including the commit and latest migration.
- `scripts/verify-migrations.sh` applies migrations twice and verifies checksums.
- `scripts/verify-backup.sh` dumps and restores a seeded disposable database and compares tenants,
  usage rows and schema version.
- `scripts/check-saas.sh` is the repeatable SaaS quality gate.

Migration files are checksummed and forward-only. Rollback is image/config rollback plus database
restore when a schema change is crossed; see the runbook.

## Phase 9 — Customer experience

- Welcome/signup panel for users without a membership.
- Guided onboarding checklist in the customer overview.
- First application registration reuses the existing Applications screen.
- First policy creation reuses the policy workspace.
- First evaluation reuses the run upload/history flow.
- Help center and product documentation are under `docs/customer/`.
- Support workflow is implemented in the customer portal and platform review screen.

## Phase 10 — Final verification

Executed locally against a disposable PostgreSQL 16 Alpine container. All 17 requested steps were
exercised; see the observed results below.

## Verification results

Environment: Linux, Python 3.14 virtualenv, PostgreSQL 16 Alpine, Node 22, Docker available.

| Check | Result |
|---|---|
| Full Python regression | 147 tests, 145 passed, 2 prerequisite skips |
| SaaS tests | 20 tests, 20 passed |
| Ruff | All checks passed |
| Python compileall | Passed |
| Frontend TypeScript + Vite build | Passed (39 modules) |
| Migration apply + checksum verify | Passed (versions 1–13; applied twice) |
| Synthetic SaaS demo | 17 recorded steps incl. signup, subscription, application, policy, evaluation, exception (block → allow), report, usage, billing webhook replay, export and closure request |
| Backup/restore comparison | Tenants, usage rows and schema version identical |
| Performance | See `docs/performance-saas.json` |

Measured on the disposable container (not production capacity):

- 500 idempotent usage events: 341 events/s.
- 40 concurrent signups at concurrency 8: 136 signups/s, p50 31.5 ms, max 41.9 ms.
- 2 000-row usage history: first page 4.5 ms, offset-1900 page 3.7 ms.
- 20 duplicate signups and 20 subscription replays: no duplicate state.

The two skipped tests are the existing OPA/Gitleaks prerequisite checks; those binaries are not
installed in this environment. They are not counted as passes.

## Implemented, locally verified, externally unverified

**Implemented and locally verified:** tenant schema and lifecycle, plans/entitlements, usage
idempotency and quotas, sandbox billing and webhook signatures, customer/platform APIs, both admin
UIs, migrations 1–13, Kubernetes/Helm templates (syntax parsed; not applied to a cluster), release
scripts, synthetic end-to-end demo and backup/restore.

**Externally unverified:** real Stripe test-mode API behavior, a live Kubernetes cluster, real OIDC
providers, managed PostgreSQL, object storage, external monitoring/alerting, horizontal scaling under
production load, real email/support delivery and actual payment lifecycle events. The `stripe-test`
adapter is contract-tested against an injected transport only.

## Commands

```bash
# Full regression against a disposable database
bash scripts/test-postgres.sh

# SaaS-only quality gate (Ruff, compile, unit + DB tests, frontend build, demo)
bash scripts/check-saas.sh

# Migration verification
APPSEC_TEST_DATABASE_URL=postgresql://user:pass@host:port/db bash scripts/verify-migrations.sh

# Backup/restore verification (two disposable containers)
bash scripts/verify-backup.sh

# Synthetic lifecycle (writes runs/m14/demo.json)
APPSEC_TEST_DATABASE_URL=... .venv/bin/python scripts/demo-saas.py

# Performance (writes docs/performance-saas.json)
APPSEC_TEST_DATABASE_URL=... .venv/bin/python scripts/benchmark-saas.py

# Release artifacts
.venv/bin/python scripts/release.py prepare
```

Start the local application with `bash scripts/local.sh` and open http://localhost:4180. To exercise
SaaS locally, set `APPSEC_SAAS_ENABLED=true` and `APPSEC_BILLING_PROVIDER=mock` for the API.

## Remaining limitations

- Billing is sandbox-only. No real charge, refund, dunning, tax or invoicing provider is integrated.
- No email delivery for invitations, usage notifications or support responses. Notifications are
  in-app/API records only.
- Workspaces are metadata; they do not create a second authorization boundary.
- Account closure is a request and a state transition. Automated legal-hold-aware deletion is not
  implemented; existing immutable records require operator retention processing.
- Plan revisions are immutable, but there is no migration tool for reassigning all tenants at once.
- Usage history uses offset pagination for compatibility; deep offsets remain acceptable at the
  measured scale but a keyset cursor is future work.
- Helm/Kubernetes manifests were parsed and reviewed but not installed on a cluster.
- The platform portal exposes the durable job list but job retry/cancel remains in the existing
  per-repository screen.
- `stripe-test` verifies key prefix and response shape against an injected transport; a live sandbox
  account was not exercised.

## Readiness assessment

The commercial SaaS layer is implemented, locally verified against real PostgreSQL, and packaged for
both hosted and self-hosted deployment. It is ready for a controlled staging pilot with a real OIDC
provider, a Stripe test account and a disposable Kubernetes namespace. It is not yet ready for
production payments or external customer onboarding until the unverified external integrations above
are exercised and the operational runbooks are rehearsed.

## Files

Created:

- `appsec/migrations/013_saas.sql` (schema and seeded plans)
- `appsec/saas.py`, `appsec/saas_api.py`, `appsec/billing.py`
- `web/src/SaaS.tsx`
- `tests/test_saas.py`
- `scripts/check-saas.sh`, `scripts/demo-saas.py`, `scripts/verify-migrations.sh`,
  `scripts/verify-backup.sh`, `scripts/benchmark-saas.py`, `scripts/release.py`
- `deploy/kubernetes/*`
- `deploy/helm/appsec/*`
- `docs/milestone-14.md`, `docs/runbooks/*`, `docs/customer/*`, `docs/developer/saas.md`,
  `docs/performance-saas.json`, `runs/m14/demo.json`
- `VERSION`

Updated:

- `appsec/config.py` (SaaS/billing settings and startup checks)
- `appsec/hosted.py` (SaaS router wiring)
- `web/src/main.tsx`, `web/src/api.ts`
- `deploy/environments/*.env.example`
- `compose.yaml` (SaaS/billing pass-through)
- `deploy/runtime-grants.sql` (SaaS table grants)
- `README.md`, `docs/architecture.md`, `docs/implementation-status.md`,
  `docs/local-development.md`, `docs/testing.md`, `docs/known-limitations.md`
- `pyproject.toml`, `web/package.json` (platform version 1.0.0)
- `docs/developer/openapi.json` (regenerated)
