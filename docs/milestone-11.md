# Milestone 11 — AI-assisted security governance

## Delivered boundary

AI is optional and advisory. The existing deterministic evaluator, historical run contracts, policy approval/publication service, and compliance assessment records remain authoritative. AI is disabled for every organization until an organization administrator opts in. Offline CLI evaluation does not depend on an AI provider.

The production route is `appsec/ai_api.py`, backed by `appsec/ai.py`. The separate experimental `ai_provider.py` and `ai_governance.py` files are not wired into this route. Their free-text responses must not be used as validated governance output.

### Provider and governance contract

- A common synchronous Provider protocol returns structured output, immutable model version, and token usage. Included providers are a deterministic local mock and an operator-owned HTTPS JSON gateway.
- Operator configuration selects endpoint/model/credential reference/prices. Organization administrators select an allowed registry key, monthly request ceiling, budget and attested evidence capabilities. Request bodies cannot supply an endpoint, credential or model.
- Gateway timeouts are bounded to 1–30 seconds; redirects are refused and responses are bounded to 256 KB. Provider failures return a generic advisory-unavailable response; raw provider bodies/errors are not logged.
- Output uses strict Pydantic schemas. Every factual claim must cite a supplied source and exactly match its scalar value and type. Invented claims, controls, fields, or sources fail validation.
- Prompt template `governance-assistant-1`, model version, actor, organization, task, usage and estimated cost are recorded. Configuration changes, completed requests and feedback generate existing audit events.
- A settings row lock serializes calls within an organization, preventing concurrent quota overspend. Budgets use UTC calendar months. Before a paid call, reserve 100,000 tokens at each configured input/output price. Validated usage replaces the reservation; unmetered failures conservatively retain it. Prices and costs are integer micro-currency units in one operator-selected currency, not verified provider billing.
- Question text is explicitly user-authored and sent to the configured gateway, but is not persisted in usage/audit records. Never put secrets in questions. Evidence documents, snippets, matched values, exception reasons and source code are never sent. Supplied text is declared untrusted in the system template.
- Opt-out takes effect for subsequent requests. An already executing call cannot be recalled. Organization settings control this route; experimental global `APPSEC_AI_ENABLED` configuration is not its enablement switch.

## Features and workflow

| Area | Implemented behavior |
|---|---|
| Policy generation | Schema/catalog/parameter validation, evidence capability checks, published baseline conflict checks; explicit unsupported requirements; save only as a draft |
| Explanations | Authorized policy control parameters, revision/state, run outcomes, unknown evidence and exception gate impact, with source links |
| Compliance | Evidence status/expiry/control and assessment judgment/outcome summaries; partial mapping candidates tied to existing requirement/evidence sources |
| Impact | Invokes the existing deterministic simulation for a saved run and proposed policy; summarizes affected applications, gate changes and unknown controls without rewriting original records |
| Reporting | On-demand executive/weekly/remediation/adoption tasks summarize selected saved analytics report facts; underlying report controls scope/time window |
| Governance | Tenant/resource checks, source reauthorization on feedback/draft-save, immutable response snapshots, usage limits, labels, feedback and opt-out |
| UI | Contextual assistant on policy workspace, evaluation detail, compliance/evidence and analytics screens; suggested questions, source IDs/links, copy, feedback, loading/error states |

The mock supports a deliberately small generation example: “Require HSTS” produces an application-level Django static setting requirement with 3,600 seconds at `settings.py`. It does not interpret arbitrary numeric or selector instructions. Administrator MFA and quarterly access reviews have no supported collectors/controls and are explicitly unsupported. A real gateway may generate any policy supported by the existing catalog, subject to the same validation.

Policy generation never publishes or grants approval. Click **Save as unreviewed draft**, inspect selectors, parameters and unsupported requirements in Policy workspace, request review, and use the existing independent reviewer/publisher process. Baseline conflicts are checked again when saving the generated draft and during publication.

For mapping suggestions, select an evidence source and a requirement ID. Candidates are explicitly partial and do not establish applicability or satisfaction. No mapping is written by AI. A reviewer must inspect the requirement and evidence and confirm the mapping using the existing Compliance management workflow. Existing management permissions apply; this release does not add a new independent dual-approval state for mapping creation.

The impact source requires a proposed policy version ID, repository ID and saved run ID. It defaults to production and default team/business-unit context. The API accepts an environment; the underlying deterministic simulation remains responsible for compatibility and unknown results.

## API

All paths start with `/api/v1/orgs/{org}/ai` and require the existing authenticated user identity.

- `GET /settings`: read current opt-in.
- `PUT /settings`: organization membership-management permission.
- `POST /assist`: organization read permission; policy generation additionally requires request permission. Run/application sources also use existing repository authorization.
- `POST /responses/{id}/feedback`: helpful, unhelpful or inaccurate; same actor and reauthorized sources.
- `POST /responses/{id}/draft`: same actor, request permission, existing draft service.

Example explanation request:

```json
{"task":"explain","question":"Explain unknown evidence and exception impact.","sources":[{"type":"run","id":"SAVED_RUN_ID","repository_id":"REPOSITORY_UUID"}]}
```

Source types are run, policy, assessment, evidence, report, simulation and requirement. Up to ten sources can be supplied through the API. UI currently selects one primary source plus an optional mapping requirement. Supplying two policy sources permits side-by-side facts; it does not produce a complete inheritance/conflict/difference analysis.

## Local setup and demonstration

Use existing development prerequisites from [local-development.md](local-development.md). No external provider is required.

```bash
.venv/bin/python scripts/demo-ai.py
bash scripts/local.sh start
# Dashboard: http://localhost:4180
```

Development startup applies migration 010. Production must run the existing migration command with owner credentials and reapply `deploy/runtime-grants.sql` before starting the API. Migration 010 stores settings, usage, immutable responses and feedback. No evaluator format migration is involved.

After obtaining a local administrator's bearer token using the existing Keycloak login, enable only the synthetic organization's mock provider:

```bash
curl --fail-with-body -X PUT "http://localhost:4180/api/v1/orgs/$ORG/ai/settings" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data '{"enabled":true,"provider_key":"mock","monthly_request_limit":100,"monthly_budget_micros":0,"capabilities":["django-static.v2"]}'
curl --fail-with-body -X POST "http://localhost:4180/api/v1/orgs/$ORG/ai/assist" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data '{"task":"generate_policy","question":"Require administrator MFA and quarterly access reviews.","sources":[]}'
```

Repeat with “Require HSTS” to see the draft. In Policy workspace open **AI assistant · advisory**, choose generate_policy, ask the question and save the draft for normal review. To disable, PUT the same settings with `enabled:false`.

The standalone demo uses synthetic scalar sources, prints an unknown evidence explanation, unsupported enterprise requirements and a draft policy; it makes zero external calls and needs neither PostgreSQL nor AI credentials.

## External gateway configuration

Set `APPSEC_AI_REGISTRY` to an operator-owned JSON file mounted in the API. Default is the zero-cost mock; `examples/ai/registry.mock.json` makes that explicit.

```json
{
  "approved-gateway": {
    "kind": "gateway",
    "url": "https://gateway.example.invalid/governance",
    "model": "operator-pinned-model",
    "credential_reference": "APPSEC_AI_GATEWAY_TOKEN",
    "timeout": 15,
    "input_micros_per_token": 1,
    "output_micros_per_token": 2
  }
}
```

Supply the token through the existing environment, mounted-file or projected-secret abstraction; never put it in registry JSON. The gateway receives model, template_version, system, task, question, minimized sources, output_schema, policy_schema, supported_catalog and max_output_tokens. It must return:

```json
{"output":{"claims":[],"recommendations":["request_review"],"unsupported":["No supported control available"],"policy":null,"mappings":[]},"model_version":"immutable-model-version","usage":{"input_tokens":10,"output_tokens":20}}
```

This is a generic gateway protocol, not a native OpenAI/Anthropic SDK adapter. Operators must implement/authenticate the gateway, pin models, configure outbound access and review provider retention, residency, pricing and contractual data use. Live-provider behavior has not been verified. The application's evidence minimization does not prevent a user from typing sensitive data into a question.

## Verification and limitations

Run:

```bash
.venv/bin/python -m unittest discover -s tests -q
.venv/bin/ruff check appsec tests scripts
.venv/bin/python -m compileall -q appsec tests scripts
npm --prefix web run build
.venv/bin/python scripts/demo-ai.py
# Disposable PostgreSQL / browser-capable host:
PATH="$PWD/.venv/bin:$PATH" bash scripts/test-postgres.sh
cd web && npx playwright test -c playwright.operations.config.ts
```

Observed results are recorded in the final verification note below. Python unit tests use deterministic mock providers or injected transports only. They cover unsupported controls, capability/baseline rejection, malicious/inaccurate claims, minimization, schema rejection, missing/cross-organization sources, disabled/denied requests, quota, unavailable/timeout providers and source-bound mapping suggestions. The optional PostgreSQL test covers migration, opt-in, usage insertion and immutable responses. The synthetic browser test covers an unknown advisory and feedback; it is not a live identity/provider test.

Remaining scope: grounded summaries intentionally use exact facts and deterministic sentence rendering, not unconstrained prose. Full inheritance/conflict narratives, rich semantic policy diffs, automatic reporting schedules and a polished multi-source context picker remain future work. Mapping candidates need human applicability assessment; no semantic correctness claim is made. Model intent interpretation cannot be proven by schema validation. Organization-level capability attestations are not a live collector health probe.

The settings lock holds a database connection during the bounded provider request, limiting per-organization throughput. There is no automatic retry or idempotency key for AI requests: a manual retry consumes another request. Immutable AI records currently follow the database backup/retention lifecycle; no per-response purge has been implemented. The API does not expose arbitrary document summarization. The absence of browser, database or live-provider verification must not be treated as a production certification.

### Observed verification — 5 December 2026

| Command | Observed result |
|---|---|
| `.venv/bin/python -m unittest discover -s tests -q` | 102 discovered; 86 passed, 16 prerequisite-dependent skips; 3.445 seconds |
| `.venv/bin/ruff check appsec tests scripts` | Passed |
| `.venv/bin/python -m compileall -q appsec tests scripts` | Passed |
| `npm --prefix web run build` | TypeScript check and Vite production build passed; 36 modules |
| `.venv/bin/python scripts/demo-ai.py` | Passed; unknown retained, unsupported requirements explicit, HSTS draft; zero external calls |
| `PATH="$PWD/.venv/bin:$PATH" bash scripts/test-postgres.sh` | Blocked: permission denied for Docker API |
| `cd web && npx playwright test -c playwright.operations.config.ts` | Blocked: configured web server could not start; no browser test counted as passed |

OPA/Gitleaks remain unavailable in this environment. Database contention, migration execution, browser behavior and live AI integration are unverified here. The full available Python regression suite passed; this is not a zero-skip release qualification.

### Files

Active implementation: `appsec/ai.py`, `appsec/ai_api.py`, existing `appsec/migrations/010_ai.sql`, `appsec/hosted.py`, `deploy/runtime-grants.sql`, `web/src/AIAssistant.tsx`, `web/src/main.tsx`, `tests/test_ai.py`, `web/tests/operations.spec.ts`, `examples/ai/registry.mock.json`, `scripts/demo-ai.py`. Documentation: this report, architecture, implementation status, local development and testing guides. An existing concurrent configuration edit received a Ruff exception-chaining fix; experimental provider/governance files were preserved and are not production entry points.
