# Milestone 5 implementation inventory

Reviewed 4 December 2026. Each classification covers the local M1–M4 contract described in the evidence column. Live provider checks are tracked separately in [known limitations](known-limitations.md).

| Module | Status | Evidence |
|---|---|---|
| 1. YAML policy configuration | Complete and verified | `appsec.yaml`, `core.policy` and the CLI tests exercise the v1 document. |
| 2. Schema validation | Complete and verified | `test_policy_validation_paths` and `test_resolution` exercise invalid fields, versions and threshold changes. |
| 3. Policy resolution | Complete and verified | `milestone2.resolve` merges baseline and repository settings with source attribution. Tests cover weakening and stricter overrides. |
| 4. Evidence management | Complete and verified | Synthetic and real-tool fixture tests check sanitized export, incomplete evidence and replay. Semgrep report parsing uses fixtures. |
| 5. OPA/Rego evaluation | Complete and verified | Ten Rego cases and Python CLI integration cover v1. Multi-control v2 uses Python. |
| 6. CLI | Complete and verified | Fresh/replay equivalence, unavailable evaluator and disconnected v2 replay tests pass. |
| 7. CI/CD integration | Implemented but unverified | `.github/workflows/appsec.yml` invokes v1 audit. Live GitHub job and required-check configuration remain external. |
| 8. PostgreSQL persistence | Complete and verified | Disposable PostgreSQL 16 ran migrations 001–003, repeated ingestion, conflicting IDs and immutable history tests. |
| 9. Organization management | Complete and verified | `PlatformTests` creates organizations, memberships, applications and repositories through the API. |
| 10. Authentication and authorization | Complete and verified | Chromium signed in through Keycloak and the gateway. Role matrix and cross-organization tests exercise API access. |
| 11. Backend APIs | Complete and verified | Hosted tests exercise registration, uploads, readback, filtering, approval and recovery. |
| 12. Frontend dashboard | Complete and verified | TypeScript and Vite built successfully. Both Playwright flows passed against Compose, including filtering, evidence navigation, review and closure. |
| 13. Exception management | Complete and verified | `test_approval_snapshot_and_expiry` verifies the exported approval, allowed run and blocked run at expiry. |
| 14. Drift detection | Complete and verified | `test_posture.py` differentiates configuration changes, policy changes, missing evidence and ambiguous causes. |
| 15. Remediation planning | Complete and verified | Local Git tests cover exact diffs, unsupported assignments, superseded plans and changed revisions. |
| 16. Approval workflows | Complete and verified | Tests cover digest validation, role checks, declined plans and revoked reviewer permissions. |
| 17. Verification workflows | Complete and verified | Local Git tests require fresh merged-revision evidence and retain open findings after failed verification. |
| 18. Background jobs | Complete and verified | `test_schedule_rollback_and_retry` interrupts a write, verifies transaction rollback and retries twice with one persisted observation. |

## Milestone 14 — SaaS commercialization

Tenant lifecycle, versioned plans/entitlements, idempotent usage metering, sandbox billing, customer
and platform administration portals, Kubernetes/Helm packaging and release engineering are
implemented. Migration 013 applies cleanly (versions 1–13). The full suite is 147 tests: 145 passed
and 2 prerequisite skips (OPA/Gitleaks binaries absent); `tests/test_saas.py` runs 20 tests against
PostgreSQL. The synthetic lifecycle and backup/restore were verified on PostgreSQL 16. Kubernetes/Helm
templates were parsed but not applied to a cluster; real Stripe/OIDC and live payment events remain
externally unverified. See [milestone-14.md](milestone-14.md).

## Integration changes

Run history now uses timestamp ordering and a stable ID tiebreaker, server-side gate filtering and pagination. Application counts come from hosted runs. Dashboard responses are keyed to the active view. Posture findings open their original run and verification evidence. The worker isolates schedule failures and retries after rollback. Database outages surface as HTTP 503, while liveness remains independent of storage.

The initial browser run failed at identity lookup. Adding the Keycloak basic client scope to the local realm restored subject claims. Both workflows then passed on a fresh realm.

## Milestone 6 follow-up

See [milestone-6.md](milestone-6.md) for the current completion report. Typed configuration, centralized roles, durable jobs, pooling, production packaging and operational APIs are implemented. This follow-up adds invitations, application restrictions, administrative/job/audit screens, migration 005 and OTLP/Grafana configuration. Ruff and frontend production builds pass; 49 Python tests pass with nine DB skips, and ten Rego tests pass. New migration/API/restore and browser deployment checks are **implemented but not locally verified** because Docker and listening sockets are unavailable. Production readiness remains conditional.

## Advanced policy management

Version 3 specification/schema, deterministic hierarchy, control registry/templates, editor, review lifecycle, simulations, scheduled publication and pinned offline distribution are implemented. The current full suite has 75 tests: 63 passed and 12 database tests skipped; ten Rego tests, Ruff and frontend build pass. The database lifecycle/concurrency and real browser workflow are implemented but not verified in this restricted environment. Existing evaluator bytes and earlier migrations remain unchanged. Details and limitations: [milestone-7.md](milestone-7.md).

## Compliance governance

Framework metadata, mappings, evidence versions/reviews, assessments, scoped auditors, reports and dashboard are implemented. See [milestone-8.md](milestone-8.md) for verification and outstanding integrations.

## Analytics

Analytics API, React views, report templates/history, scheduled generation and exports are implemented. Synthetic calculation benchmarks pass; real PostgreSQL latency and scheduled-report verification remain pending. See milestone-9.md.

## Enterprise integrations

Enterprise framework, API, dashboard, CI examples and mock contracts are implemented. Full remote reconciliation, extra remediation providers and SCIM provisioning remain incomplete. 75 Python tests pass with 15 prerequisite skips; no live services were contacted. See milestone-10.md.

## AI-assisted governance

Implemented the optional advisory provider boundary, organization opt-in/budgets, source-grounded outputs, schema/baseline-checked policy drafts, partial mapping suggestions, deterministic simulation summaries, contextual UI, usage/audit provenance and feedback. See [milestone-11.md](milestone-11.md) for exact behavior, verification and remaining narrative/production qualification work. AI cannot publish policies or change evaluation results.

## Multi-cloud governance

Implemented AWS/Azure/GCP/Kubernetes account registrations, versioned sanitized exports/schemas, deterministic assessments, immutable history, baselines/drift, partial framework mappings, change review/verification and dashboard/reports. Synthetic four-provider verification passed. Native collectors/direct writes are not included; database/browser/live exporter qualification remains unverified. See [milestone-12.md](milestone-12.md).

## Developer platform

Implemented the additive API facade/error contract, scoped service reads, keyed creation commands, Python/TypeScript clients, generated OpenAPI types, reviewed declarative plugin registry, six samples, developer screen/reference and local VS Code extension. Local builds and contract tests pass; real database/HTTP/browser/editor qualification remains open. See [milestone-13.md](milestone-13.md) for exact scope, artifacts and limitations.


30 December 2026: SaaS metering connected to product transactions; production web upstream configurable for Kubernetes/Helm. Local unit/build checks passed; DB/browser/cluster qualification remains blocked. Commercial readiness is not established; see milestone-14.md.
