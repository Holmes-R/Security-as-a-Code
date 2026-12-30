# How a decision reaches the dashboard

The version 1 CLI validates YAML in `core.py`, binds evidence to a commit and invokes OPA with `policy.rego`. Its audit output supports local replay. The version 2 CLI uses `milestone2.py` for policy resolution, multi-control evaluation and time-sensitive exceptions. Use `appsec decide` to produce the version 2 snapshot accepted by the hosted API. A v1 evidence record can supply the secrets control inside that snapshot.

## Hosted runs

CI submits the snapshot to `POST /api/v1/ci/runs`. FastAPI checks repository ownership, validates the snapshot and its approvals, and replays the decision. A repository-scoped external ID maps to a UUID in append-only history. Identical uploads reuse the stored record. Conflicting content returns HTTP 409. Run details restore the external ID.

The browser reaches OAuth2 Proxy, Keycloak, Nginx and FastAPI. The API checks membership and role before returning application, policy, exception or run records. The dashboard lists 20 runs at a time and requests one extra row to detect the next page. It filters on the server and keys each response by screen, organization, repository and query.

## Scheduled observations

A manager assigns a published organization policy to a repository environment. The worker locks one schedule at a time. A failed transaction rolls back its state, observations and timeline together. The next poll can retry it while other schedules continue. Each scheduled run appears in history under `scheduled-<run_id>`. Findings link to the last failing observation and, once closed, the verification observation.

The local Git provider edits a supported static HSTS assignment after a separate reviewer approves the plan digest. The provider supplies the merged revision. A matching fresh observation must pass before the finding closes. See [the remediation workflow](../MILESTONE4.md) for the state transitions.

## Production operations and administration

`config.py` supplies typed startup-validated settings to the API, worker and operator CLI. Offline evaluation remains independent. `database.py` pools bounded connections with explicit commit/rollback; `migrations.py` checks ordered migration digests. Apply 001–005 with owner credentials before starting production runtime credentials.

`iam.py` owns the permission registry. Organization roles are the first authorization boundary; optional `application_restrictions` intersect those powers in repository operations and application lists. Organization/platform administrators retain recovery access. Organization-wide policies and audit remain visible according to organization membership. CI credentials bypass user roles only for their repository-scoped upload endpoint.

`administration_api.py` adds typed invitation requests, acceptance and revocation, paged memberships and application restrictions. Invitations bind an existing Keycloak subject and expire exclusively at the stored instant. Acceptance locks the row, rechecks inviter permissions, inserts a missing membership and records acceptance atomically. Existing memberships are never overwritten by invitations. API modules import shared authorization functions lazily to avoid a route-registration cycle.

`audit_events` is append-only with actor, organization, action/resource, timestamp, generated correlation ID, outcome and optional previous/new references. Business events commit with their mutation; request failures are sanitized operational logs. `operations_api.py` exposes authorized filtered export, durable job control, heartbeat health and metrics. The dashboard uses shared transport in `api.ts` and separate administration components.

`reliable_jobs` leases/fences schedule processing, kills overdue children, persists retry/backoff and recovers interrupted work. `posture_store.py` archives observations before compacting recent schedule state. Findings close only on matching passing verification. Prometheus-compatible metrics and optional OTLP/HTTP JSON operation spans contain no native scanner/request content. Grafana/collector examples live in `deploy/monitoring`.

## Advanced policy authoring

`policy_management.py` validates v3 against `policy-v3.schema.json`, resolves five selector-scoped levels, records origins and filters evidence before invoking the unchanged v2 decision engine. `policy_editor.py` edits YAML scalars by parser offsets. `policy_cli.py` supplies local policy commands, digest-pinned cache synchronization and advanced evaluation. Compiler/evaluator fingerprints guard replay compatibility.

Migration 006 introduces mutable version-locked drafts, immutable reviews/publications/bundles and active policy pointers. `policy_service.py` serializes publication, validates inheritance, requires separate review and supports future publication via the existing worker. `policy_api.py` authorizes authoring, previews, simulations and exports per organization/repository. Simulations never write original run decisions. `PolicyWorkspace.tsx` provides source/visual editing and review operations. Legacy CI ingestion remains v2; advanced evaluation receipts are separate local outputs. See [milestone-7.md](milestone-7.md).

## Compliance governance

`compliance.py` defines typed framework/mapping/evidence/assessment contracts. Migration 007 stores tenant-scoped metadata and append-only assessments/reviews; `compliance_storage.py` provides content-addressed local/S3 interfaces. `compliance_api.py` authorizes lists, details, writes and exports; technical run snapshots and manual judgments are stored independently. `web/src/Compliance.tsx` presents governance data. See [milestone-8.md](milestone-8.md).

## Analytics

Analytics uses indexed run summaries and bounded joins to persisted posture/compliance/job records. `analytics.py` defines formulas; `analytics_api.py` enforces scope and snapshots; migration 008 stores labels/templates/reports. Existing worker executes scheduled report slots.

## Enterprise integrations

Enterprise integrations use an operator registry and existing secret references. Migration 009 stores connections/deduplicated deliveries/immutable history; the existing worker dispatches with authorization rechecks. `enterprise.py` supplies injected transports, and `enterprise_identity.py` supplies controlled group mapping. See milestone-10.md for unsupported workflows.

## Optional AI assistance

The hosted AI router uses server-authorized scalar source snapshots and strict source-equal factual claims. It never calls policy publication, exception approval, remediation mutation or assessment completion. Generated policies pass the existing schema and baseline checks and enter the existing draft service. Deterministic simulation runs before impact summarization. Organization settings serialize metered calls; immutable usage/response rows and existing audit events retain provenance. Providers are a local mock or an operator-configured HTTPS JSON gateway using existing secret references. See [milestone-11.md](milestone-11.md) for privacy boundaries and incomplete advanced narrative workflows.

## Multi-cloud governance

Migration 011 stores immutable account-bound snapshots, policies, evaluations and approved baselines. cloud.py validates exported-resource evidence and evaluates ten typed categories without changing Git evaluator fingerprints. cloud_api.py reuses membership/repository authorization, transactions, audit events and secret-backed HTTPS transport. Mappings reference existing framework requirements. Change requests require independent review and fresh matching evidence; they never invoke a cloud writer. See [milestone-12.md](milestone-12.md) for trust boundaries and qualification.

## Developer platform and declarative extensions

The additive developer facade standardizes selected list/command contracts while preserving legacy v1 bodies. PublicContract adds error/lifecycle metadata; user JWT Bearer tokens and repository service scopes remain separate authentication boundaries. Migration 012 serializes keyed creation commands and stores reviewed plugin versions/history. Plugins are capability-limited data interpreted by fixed host adapters, never uploaded executable code. Python/TypeScript SDKs share API v1 semantics; generated OpenAPI types and the local CLI-backed VS Code extension do not alter the evaluator. See [milestone-13.md](milestone-13.md).

## SaaS commercialization and enterprise deployment

Migration 013 adds `saas_plans`, `saas_tenants`, `saas_workspaces`, `saas_usage`, `saas_usage_commands`, `saas_notifications`, `saas_invoices`, `saas_support_cases`, `saas_incidents` and `saas_events`. Plans are immutable per revision; tenants pin a revision so publishing never silently changes entitlements. `saas.py` resolves entitlements, enforces the organization lifecycle and records idempotent append-only usage; quota breaches return HTTP 429 before the event is stored. `billing.py` is a provider protocol with deterministic mock, operator HTTPS gateway and a `stripe-test` adapter that rejects non-test keys. Webhooks are HMAC-verified, body-bounded, deduplicated and sequence-ordered; subscription commands and signup are idempotent per key. The SaaS router is mounted by `hosted.py` behind `APPSEC_SAAS_ENABLED`; platform routes require a `platform_administrators` row. `web/src/SaaS.tsx` adds customer and platform administration portals. Hosted and self-hosted installations share the images and migrations (`deploy/kubernetes`, `deploy/helm/appsec`). See [milestone-14.md](milestone-14.md).


SaaS product operations now enforce tenant lifecycle and transactional usage via authorization and successful audit events. See milestone-14.md follow-up for metric boundaries and exclusions.

Version 3 receipts add pinned policy envelopes and replayable authoritative decisions; see [decision-receipts.md](decision-receipts.md). Repository-scoped pin registration is separate from CI submission. Historical evaluator implementations remain unchanged.
