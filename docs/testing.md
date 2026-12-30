# Milestone 5 verification

Install the [local development dependencies](local-development.md). On Linux x86-64, run the following from the project root. The installer verifies upstream checksums. The database script starts a disposable PostgreSQL 16 Alpine container on a random loopback port and removes it on exit.

```bash
bash scripts/install-tools.sh
export PATH="$PWD/.venv/bin:$PWD/.tools:$PATH"
bash scripts/test-postgres.sh
opa test appsec/policy.rego tests/policy_test.rego
python -m compileall -q appsec tests scripts
npm --prefix web run build
docker compose --profile posture config --quiet
bash scripts/local.sh demo
```

For quick local iteration use `python -m unittest discover -s tests -v`. Tests with missing binaries or database access skip. Use the disposable database command above for full coverage. Run lint with `ruff check appsec tests scripts --statistics` after installing Ruff.

| Scenario | Automated evidence |
|---|---|
| Onboarding | PlatformTests creates an organization, registers an application and assigns a published policy to staging. Browser tests register an app and display persisted applications. |
| Evaluation and violation | Synthetic clean, blocked, interrupted and wrong-commit cases run through the CLI. The browser uploads a v2 fixture twice and opens its stored evidence and next action. |
| Exceptions | A separate reviewer approves a request. The API test exports the approval and ingests decisions before and exactly at expiry. |
| Drift | The demo seed commits a passing setting followed by a regression. Playwright opens the resulting evidence. |
| Remediation | The posture browser test reviews the diff, switches actors, merges locally and checks verification. Python tests cover stale and failed verification. |
| Recovery | TestClient simulates a database outage. A worker interruption after writing tests rollback and idempotent retry. CLI tests cover missing OPA and disconnected replay. |

The hosted fixture uses synthetic scanner summaries. For an offline Git-only demonstration run `PYTHONPATH=. .venv/bin/python scripts/demo-m4.py`.

## Observed on 4 December 2026

- All 38 Python tests passed with PostgreSQL 16 Alpine, OPA and Gitleaks available. There were zero skips. The first run of the added tests shared a mutable target fixture. Copying that target isolated later tests and the complete rerun passed.
- All 10 Rego tests passed. Python byte compilation, Compose configuration and the TypeScript/Vite production build passed.
- Both Chromium tests passed in 10.7 seconds on the fresh synthetic Compose demo. The first run exposed a missing default Keycloak client scope. The demo removed its volumes on exit.
- Ruff reported 141 diagnostics across the Python tree. These include 57 function defaults, 38 import ordering issues and 11 unused imports. Lint remains open.

## Milestone 6 follow-up

The new operational tests and production release checks are described in [production-readiness.md](production-readiness.md). That report records the current environment's results separately from the successful Milestone 5 run above. Use `scripts/release-check.sh` on a disposable Docker-enabled CI host for the full database/browser/image checks, and `scripts/benchmark.py` for generated performance data.

## Milestone 6 expanded qualification

Latest follow-up: 58 Python tests discovered, 49 passed, nine PostgreSQL tests skipped. Ten Rego tests passed. Repository Ruff checks now pass with documented immutable-evaluator exclusions; Python compilation, dependency consistency, shell syntax and TypeScript/Vite build passed. `scripts/quality.sh` repeats these checks. `tests/test_administration.py` adds typed/API schema, invitation boundary, permission/retry and optional database checks.

Two synthetic browser contract tests are in `web/tests/operations.spec.ts`; run with `web/playwright.operations.config.ts`. They are excluded from the real Keycloak suite because they mock API responses. Execution here was blocked by listener EPERM; real stack tests and migration/restore/load checks were blocked by Docker permission denial. Neither is counted as passed. The release script runs both browser suites separately. Full results and commands are in [milestone-6.md](milestone-6.md).

## Advanced policy regression

`tests/test_policy_management.py` covers schema/migration, hierarchy/conflicts, origins, exception expiry, simulations, scalar editor synchronization, pinned bundles, offline cache, review authorization and CLI exits. Optional PostgreSQL tests cover immutable publication, rollback, concurrent publishing and scheduled publication. `web/tests/policy.spec.ts` adds the full organization/developer/reviewer flow; the synthetic operations suite also checks editor synchronization.

Observed: 75 Python tests discovered, 63 passed, 12 PostgreSQL-dependent skipped; ten Rego tests passed; Ruff, compilation, shell syntax and TypeScript/Vite production build passed. Docker access and Vite listeners are denied here, so SQL/browser checks remain unverified. Run `scripts/quality.sh`, `scripts/test-postgres.sh` and `scripts/local.sh demo` on a disposable enabled host. See [milestone-7.md](milestone-7.md).

## Compliance checks

Run `.venv/bin/python -m unittest discover -s tests -v`, `.venv/bin/ruff check appsec tests scripts`, `npm --prefix web run build`, and the disposable PostgreSQL script `bash scripts/test-postgres.sh`. See [milestone-8.md](milestone-8.md) for observed outcomes and limitations.

## Analytics

Analytics tests are in `tests/test_analytics.py`. Run the full Python suite, Ruff and frontend build; synthetic performance is recorded in `docs/analytics/performance.json`. Database and browser validation remain environment-dependent.

## Enterprise integrations

Enterprise tests inject MockTransport for all connectors, errors and duplicate cases. `.venv/bin/python -m unittest tests/test_enterprise.py -v` runs them without external services. Full suite: 90 tests, 75 passed and 15 prerequisite skips. Live-provider integration is unverified.

## AI governance

`tests/test_ai.py` uses deterministic providers and injected transport errors. It checks incorrect claims, unsupported controls, missing sources, permission/organization boundaries, minimization, opt-out, quota and failure handling. An optional PostgreSQL test verifies migration/usage/immutability; the operations browser suite contains advisory/feedback coverage. Run the commands and inspect the observed qualification in [milestone-11.md](milestone-11.md); skipped integration tests are not passes.

## Cloud governance

tests/test_cloud.py covers normalized contracts, integrity, expiry boundaries, policy-bound provider judgments, account isolation, IaC associations, history, reports and review/verification. Optional PostgreSQL tests cover migrations/import/history/immutability. The operations browser suite includes inventory-to-evidence navigation. Latest regression: 116 discovered, 99 passed, 17 prerequisite skips. Database/browser execution remains blocked locally; see [milestone-12.md](milestone-12.md).

## Developer platform

scripts/check-developer.sh runs regression, lint, Python compilation, generated OpenAPI export, TypeScript compilation, seven Node SDK/extension tests, frontend build, plugin demos and local package builds. Latest Python suite: 127 discovered, 109 passed, 18 prerequisite skips. Tests include SDK-to-handler contracts and actual CLI validation; a real hosted HTTP check, PostgreSQL migration/concurrency, browser workflow and installed VS Code testing remain unverified locally. See [milestone-13.md](milestone-13.md).

## SaaS commercialization

`tests/test_saas.py` covers plan/entitlement models, pure lifecycle logic, billing provider
selection and signature handling, and PostgreSQL integration for signup idempotency, usage
idempotency/quotas, plan changes, webhook replay, immutability and platform endpoints.
`scripts/check-saas.sh` runs Ruff, compilation, the SaaS suite, the frontend build, migration
verification, the synthetic demo and release checks against a disposable PostgreSQL. Added contract
tests assert the disabled-capability response and the registered route set. Latest full regression:
147 discovered, 145 passed, 2 prerequisite skips (OPA/Gitleaks). The synthetic demo and backup
restore were verified against PostgreSQL 16. Kubernetes/Helm templates were parsed but not applied to
a cluster. See [milestone-14.md](milestone-14.md).


New SaaS boundary checks: `.venv/bin/python -m unittest tests.test_saas_operations -v`. Set APPSEC_TEST_DATABASE_URL to an isolated PostgreSQL database for product transaction and HTTP cases. Skips are incomplete qualification; see milestone-14.md.
