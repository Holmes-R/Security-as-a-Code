# Milestone 13 — Developer platform, SDKs and plugin ecosystem

## Implementation

Delivered an additive developer API, two locally distributable SDKs, a declarative plugin ABI and organization registry, a local VS Code extension, source-controlled developer portal and runnable samples. Existing evaluation engines, historical run formats and domain authorization remain authoritative.

### Public API

The /api/v1/developer facade provides typed organization/application/policy-version page envelopes, filtering and idempotent commands for application registration and policy drafts. Existing successful response bodies are preserved. API errors now add code, request_id and retryable while retaining detail/diagnostics. Existing correlation, tracing, logging and origin protections remain in effect.

Live OpenAPI and the checked-in snapshot declare user OIDC, repository-service and webhook-signature authentication separately. User clients may now send an independently verified OIDC Bearer access token; forwarded proxy tokens remain supported.

Migration 012 adds credential scopes. Existing tokens default to runs:submit; managers may explicitly grant runs:read for repository run summaries. Rotation retains scopes; revocation/expiry remain enforced. Service credentials cannot become organization administrators or plugin reviewers.

API-Version and lifecycle metadata accompany v1 responses. The legacy direct policy publication route is deprecated without removal or a sunset; the successor is the reviewed policy workspace workflow.

Idempotency keys are scoped to organization/actor, checked against normalized content and serialized with PostgreSQL advisory transaction locks. Authorization is rechecked before cached responses. Mutation and receipt share the existing transaction. CI ingestion and plugin registration retain their content-based retry contracts. Other legacy writes do not acquire retry safety merely by accepting an SDK call.

### Python and TypeScript SDKs

Both clients cover organizations, applications, policies/versions, sanitized run submission, evaluations, exceptions, compliance frameworks, saved reports and remediation review. They support bounded retries/timeouts, structured exceptions, generic pagination helpers, explicit application iteration, URL encoding, redirect refusal and response-size bounds.

Python ships typed metadata clients and py.typed. TypeScript ships declarations and generated OpenAPI component types, supports ESM Node.js 18+ and appropriate same-origin browser contexts. Extensible legacy run/report/exception payloads use typed JSON records; this is not exhaustive field-by-field modeling of every historical payload version.

No runtime dependencies were added. SDK samples are in examples/sdk. Retries are restricted to GET, CI submission and keyed facade commands. Remediation approval and other unprotected writes are not retried automatically. Tokens remain host-managed; there is no automatic token refresh.

### Plugin framework and registry

ABI appsec-plugin/1 is declarative, not an arbitrary third-party code loader. Manifests include name/version/publisher/description, kind, capabilities, compatibility, configuration schema, payload and SHA-256 integrity. The published schema is appsec/plugin-manifest-v1.schema.json.

Six host-controlled extension interfaces are implemented:
- Synthetic evidence importer: validates cloud snapshot input and returns normalized evidence.
- Policy template: returns a schema-valid draft.
- Compliance mapping: returns a partial mapping suggestion.
- Report exporter: CSV from allowlisted control/decision rows.
- Notification: local event receipt without external delivery.
- Dashboard: text-only card rendered by React.

Manifest capabilities are exact per kind. Configuration supports a documented closed-object JSON Schema subset. Plugins cannot resolve remote refs, execute uploaded Python/JavaScript, spawn subprocesses, contact providers, publish policies, approve evidence or mutate evaluations.

Organization registration is disabled/pending by default. An independent approver reviews the exact digest; managers separately enable the approved version. Disable, deprecate, version-conflict rejection, compatibility reporting and append-only installation history are implemented. Invocation rechecks state and digest under a row lock. Publisher identity is not cryptographically verified: integrity is not a signature.

The Developer platform screen connects registry inspection, registration, approval/rejection, enable/disable, deprecation, history and invocation to functional APIs. Rendered dashboard extensions contain text, never arbitrary components.

### VS Code and developer portal

The extension recognizes appsec.yaml/appsec.yml, bundles v1/v2/v3 schemas, integrates the YAML extension, validates saved policies via the local CLI, offers effective policy preview and version comparison, displays saved evaluation JSON and includes offline policy documentation.

CLI execution is disabled in untrusted workspaces. Workspace executable overrides are ignored; global executable settings use execFile argument arrays without a shell, with bounded timeout/output. Preview does not publish policies or download arbitrary files. Merely opening a result does not claim it has been replay-verified.

The authenticated reference at /api/v1/developer/reference and OpenAPI at /api/v1/developer/openapi.json work through the existing proxy with no CDN or new service. Written guides cover API/authentication, SDK installation, policy/evidence contracts, plugin development, webhooks, versioning and release migration.

## Setup and reproduce

Use existing repository prerequisites; no external publication is performed.

~~~bash
bash scripts/check-developer.sh
.venv/bin/python scripts/demo-plugins.py
bash scripts/local.sh start
~~~

Open http://localhost:4180 → Developer platform. Development startup applies migration 012. Production must apply migrations using owner credentials, then reapply deploy/runtime-grants.sql before starting runtime credentials.

Install local SDK distributions:
~~~bash
.venv/bin/python -m pip install --no-deps dist/packages/appsec_sdk-0.1.0-py3-none-any.whl
# In a separate example Node project:
npm install /ABSOLUTE/PATH/dist/packages/appsec-sdk-0.1.0.tgz
~~~

Install dist/packages/appsec-governance-0.1.0.vsix through VS Code's Install from VSIX command. Its YAML extension dependency must be installed in that editor environment.

For the plugin demonstration, register examples/plugins/notification.json, inspect the exact manifest, sign in as a different approver, approve its digest, then enable as a manager. Invoke with:
~~~json
{"configuration":{},"payload":{"event":"evaluation.failed","reference":"synthetic-run"}}
~~~
The result explicitly says delivered_externally:false. Disable the plugin and invocation must be rejected. The standalone demo exercises all six samples without a database or credentials.

Read-only SDK smoke against the actual local hosted application:
~~~bash
export APPSEC_SDK_TOKEN='LOCAL_OIDC_ACCESS_TOKEN'
PYTHONPATH=sdk/python .venv/bin/python scripts/sdk-hosted-smoke.py
~~~
The smoke refuses non-localhost origins. It reads authorized organizations, applications and policy versions without creating resources.

## Verification

Baseline before changes: 116 Python tests, 99 passed and 17 prerequisite skips.

Observed local qualification:
- Full regression: 127 Python tests, 109 passed and 18 prerequisite skips.
- Developer-specific Python tests: ten passed, one disposable PostgreSQL lifecycle/idempotency test skipped.
- Seven JavaScript tests passed: four SDK contracts and three extension trust/command/schema tests, run with Node test isolation disabled to expose individual tests in this sandbox.
- Ruff passed across application/tests/scripts/Python SDK/examples.
- Python compilation, SDK TypeScript compilation and frontend TypeScript/Vite build passed (38 frontend modules).
- Six declarative plugin demonstrations passed with zero external calls.
- Python wheel, npm tarball and unsigned VSIX archive built locally. npm's default read-only cache initially blocked packing; the documented build uses a writable /tmp cache.
- SDK-to-hosted-handler contract and actual CLI validation tests passed.
- A real hosted HTTP SDK check was not completed: Uvicorn is absent here; a bounded ASGI HTTP probe timed out. It is not counted as a pass.
- Disposable PostgreSQL verification was blocked by Docker socket permission denial.
- Playwright could not start its configured web server; the new synthetic registry browser test is provided but not counted as passed.
- Installed VS Code/YAML extension integration was not run. Mock host and actual CLI tests do not substitute for editor installation testing.
- OPA/Gitleaks prerequisite skips remain; their evaluator source files were not changed.

Repeat exact checks:
~~~bash
.venv/bin/ruff check appsec tests scripts sdk/python examples/sdk
.venv/bin/python -m unittest discover -s tests -q
.venv/bin/python scripts/export-api.py
web/node_modules/.bin/tsc -p sdk/typescript/tsconfig.json
node --test --test-isolation=none --test-reporter=spec sdk/typescript/tests/*.mjs vscode/extension.test.cjs
npm --prefix web run build
.venv/bin/python -m compileall -q appsec sdk/python scripts tests
PATH="$PWD/.venv/bin:$PATH" bash scripts/test-postgres.sh
(cd web && npx playwright test -c playwright.operations.config.ts)
~~~

## Limitations and next qualification

The implementation is locally built and contract-tested, not externally release-certified. Database migration/concurrency, real authenticated SDK HTTP flow, browser workflow and installed editor completion/diagnostics need an enabled disposable environment. No artifact was published and no git push occurred.

Only the new developer lists have normalized page envelopes; legacy lists remain compatible. Idempotency is implemented for explicit commands, not every old mutation. No SDK token refresh, automatic report scheduling or new webhook delivery engine is introduced. Dynamic legacy response payloads remain JSON typed. Plugin execution is limited to the six reviewed host interfaces, not arbitrary third-party executable extensions. Plugin output is not automatically committed as domain evidence/policy/mappings. Package signing, publisher verification, revocation feeds and automatic idempotency/history retention are not implemented.

Before external release, follow docs/developer/migrations.md: run full database/browser/HTTP/editor checks, inspect OpenAPI and generated-type diffs, verify package contents, choose licensing/signing/provenance and dependency scanning processes, and set explicit versions. No new production deployment is implied by a successful local package build.

## Files

Created:
- appsec/developer_api.py, public_contract.py, plugins.py, plugin_api.py, plugin-manifest-v1.schema.json.
- appsec/migrations/012_developer.sql.
- sdk/python/pyproject.toml and appsec_sdk package; sdk/typescript package/config/source/generated types/tests.
- vscode/package.json, extension.cjs, extension.test.cjs, policy.schema.json, POLICY.md.
- web/src/Developer.tsx; tests/test_developer_platform.py.
- scripts/export-api.py, package-developer.py, demo-plugins.py, sdk-hosted-smoke.py, check-developer.sh.
- examples/plugins (six manifests), examples/sdk (Python/TypeScript reads).
- docs/developer portal guides/OpenAPI snapshot and this report.

Updated: appsec/hosted.py, deploy/runtime-grants.sql, web/src/main.tsx, web/tests/operations.spec.ts, README.md and architecture/implementation-status/local-development/testing docs.

Local artifacts: dist/packages/appsec_sdk-0.1.0-py3-none-any.whl, appsec-sdk-0.1.0.tgz and appsec-governance-0.1.0.vsix. Build output remains outside tracked source.
