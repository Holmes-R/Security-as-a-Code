# Advanced Policy Management

Implementation delivered in the repository. Existing v1/v2 policy/evidence/run contracts, evaluator bundle bytes and migrations 001–005 remain unchanged. No commit, GitHub push, external publication or provider write was performed.

## Design and compatibility

The new authoring format has `version: 3`. `revision` identifies a particular version of one logical policy; it is distinct from the format version. The machine-readable [JSON Schema](../appsec/policy-v3.schema.json) uses JSON Schema 2020-12. Server and offline validation use the same schema plus the existing control validator. Duplicate keys, aliases, excessive nesting, unknown fields/controls and invalid types fail with field/line/column diagnostics. YAML is data, never imported or executed.

Required fields:

| Field | Meaning |
|---|---|
| `id`, `revision` | Stable policy identifier and positive immutable revision |
| `metadata` | Description, owner, tags |
| `level` | organization, business_unit, team, application, environment |
| `selectors` | Applications, environments, business units and teams; exact strings or literal `*` |
| `controls` | Registered IDs, mandatory flag, committed-tree scope, parameters and evidence constraints |
| `evaluation` | `mode: all`, `unknown: block` for mandatory requirements; unsupported modes are rejected |
| `exception_refs` | IDs selecting independently trusted approvals; never approvals themselves |

The controls compile to the existing v2 evaluator contract. Evidence acceptance constraints and detailed provenance live alongside it. The advanced evaluation boundary filters unavailable/incompatible evidence before invoking `milestone2.decisions`; it does not duplicate control decisions. Optional-control behavior remains compatible. All mandatory unknown results block unless a trusted, referenced, active exception changes the gate, while the original unknown/failure remains visible.

`appsec policy validate old.yaml --migrate` explicitly converts v1/v2 input to v3 on stdout. Existing records/files are not rewritten. The old `appsec validate`, `audit`, `evaluate`, `decide`, and `replay` commands retain their behavior. Advanced pinned evaluation has its own additive command below. A v1 fixture and old snapshot are included in compatibility tests.

## Deterministic inheritance

Resolution orders matching policies by organization → business unit → team → application → environment, independent of input order. All selector dimensions must match. Empty selector lists select nothing. A matching organization policy is mandatory; no fallback silently omits it. More than one matching policy at a level is an explicit conflict. Intermediate levels may be absent.

- Parent controls cannot be removed by omission, and a mandatory control cannot become optional.
- HSTS seconds may increase; its settings path cannot change under an inherited requirement.
- Semgrep thresholds may move from error → warning → info, which is stricter.
- Scope and accepted evidence type are fixed by the control catalog.
- Empty accepted scanner/ruleset version lists mean unrestricted. Children may narrow a nonempty list, never broaden it or replace it with an empty list.
- Equal values retain their original origin. Every effective flag, parameter, scope and evidence requirement records policy ID, revision, hierarchy level and digest. Evaluation preferences and exception references also identify their origins.
- Exception references accumulate, but a waiver requires a separately trusted approval matching repository/control/scope and evaluation time. At exactly `expires_at`, the exception is expired.

Publication validates overlapping parent/child selector combinations and rejects ambiguous same-level publications. An organization-wide transaction lock serializes publication conflict checks. Preview can temporarily replace one policy with a proposed document; this is a what-if operation, not permission to modify the active baseline.

## Control support

`policy_management.registry()` exposes stable IDs, title, description, category, parameter JSON Schema, evidence type, adapter, scope, remediation capability, documentation, version and lifecycle.

| Control | UI status | Limits |
|---|---|---|
| `secrets.no_findings` | Supported | Existing committed-tree Gitleaks contract |
| `django.hsts` | Supported | Static settings inspection; existing exact-diff remediation |
| `semgrep.severity_threshold` | Partially supported | Adapter and fixtures exist; live scanner integration remains unverified here |
| `http.hsts_deployed` | Unavailable | Catalog information only; rejected by the policy schema, no collector or remediation claimed |

Seven templates cover Django, FastAPI, REST APIs, internal services, public-facing applications, development and production. Templates activate only implemented controls: secret scanning, plus static HSTS for Django. They do not imply framework-specific controls exist. The workspace disables template selection until the author explicitly confirms the necessary configured evidence sources. This is operator attestation, not scanner discovery; missing runtime evidence still blocks mandatory controls.

## Workspace and lifecycle

Open **Policy workspace** from the dashboard. It provides YAML source, a syntax-highlighted view, schema-derived completion suggestions, inline validation with jump-to-error, visual metadata/control parameter fields, effective-policy preview, saved-evidence simulation, templates and paginated version history. Visual scalar edits use YAML node offsets and preserve unrelated comments and formatting. Structure, selectors and new controls are edited in YAML. Source is stored verbatim except the server-assigned revision scalar.

Monaco could not be installed because the package registry failed DNS resolution. The implementation uses the existing React stack and native accessible editing controls rather than a CDN/runtime download. Highlighting is a separate source view, not an IDE overlay; structural visual editing and full language-server completions are not claimed. Anchored YAML must be edited in source mode; aliases are unsupported.

Lifecycle:

```mermaid
stateDiagram-v2
    [*] --> Draft
    Draft --> PendingReview: Author requests review
    PendingReview --> Draft: Reviewer rejects with reason
    PendingReview --> Approved: Different actor approves digest
    Approved --> Published: Authorized publisher
    Published --> Deprecated
    Deprecated --> Archived
```

Developers can author drafts/request review; approvers can independently approve/reject; managers/security engineers/administrators can publish. Self-review is prohibited. Draft saves and lifecycle actions require the latest edit version, returning 409 on stale requests. Reviewed content cannot be edited; rejection returns it to draft. Publication rechecks reviewer and publisher permissions. Membership rows are locked during those checks to serialize permission changes with publication.

Published rows, bundle snapshots and review history are immutable at the database layer. Deprecation removes the active pointer; it does not erase history or reactivate an older policy. Rollback copies a published source into a new draft revision and requires fresh review/publication. Concurrent publication of the same reviewed version yields one publication and a stale-version conflict for the other request. Older revisions cannot replace newer active ones.

A publisher can schedule an approved version using a timezone-aware timestamp. The existing posture worker checks due publications approximately every ten seconds. Permission or inheritance conflicts clear the schedule and audit `policy.publication_blocked`; the approved content remains available for explicit resolution/rescheduling. Scheduled publication requires the worker running. Publication alone does not rewrite past decisions or distribute new policies to clients automatically.

## Simulation and distribution

Simulation is scoped to an authorized repository and up to 100 selected saved runs. It returns original and proposed results, newly failing/passing/unknown controls, actual affected application identity, evaluation times and estimated gate changes. It never changes the stored run, its evidence, its exceptions or its gate. The original decision uses its historical evaluation time; the proposed decision uses the explicitly supplied time and currently trusted approval snapshot. This difference is visible, including expired exceptions.

Authorized readers may export a bundle from active **published** policies for a context. The server persists an immutable bundle, returning its SHA-256 pin. It contains source policy documents, resolution/provenance, context, format version, compiler-source fingerprint and existing evaluator fingerprint. Exporting is not publication. Retrieval is organization-authorized, including pinned historical bundles.

`policy pull` verifies an independently trusted pin, exact compatibility and recomputed resolution, then atomically caches the bundle. Remote sources must use HTTPS without embedded credentials; redirects are refused. An optional `APPSEC_POLICY_TOKEN` supplies an OIDC access token through `X-Forwarded-Access-Token` to a trusted API endpoint. Use a protected direct API route or gateway explicitly configured for this machine authentication; browser OAuth redirects are not followed. Tokens are never cached or printed. Repository CI upload tokens do not grant policy-read permissions.

A hash is an integrity pin, **not a signature or trust source**. Obtain it through the authenticated workspace/review process and put it in trusted CI configuration outside the candidate checkout. An attacker-controlled bundle and attacker-controlled pin provide no trust. Offline operation uses only the requested cached pin. Cache history lists incompatible older bundles as such; evaluation requires the archived compiler/evaluator version for those bundles. No automatic “latest” fallback occurs.

Published versions also retain a v2 `hosted_policies` reference for lineage compatibility. The legacy listing excludes these projections, and legacy policy-detail/schedule APIs reject using them as gate policies. That projection cannot represent v3 evidence constraints or exception-reference filtering and **must not be used as the authoritative v3 gate**. Use the pinned advanced evaluation boundary. Existing scheduled posture jobs and v2 CI ingestion remain unchanged; automatic v3 rollout into those jobs is not implemented. New evaluation receipts are local outputs and are not accepted as legacy v2 CI upload records.

## CLI and repeatable demonstration

From the repository root with the existing virtualenv:

```bash
bash scripts/demo-policy.sh
```

This generates synthetic source/evidence and exercises all eight requested commands. Observed: original gate `allow`, proposed gate `block`, newly failing `django.hsts`, source `application-policy` revision 1, successful verified cache replay with no network. Outputs are under `runs/policy-demo/`.

Exact examples:

```bash
.venv/bin/python -m appsec.cli policy validate appsec.yaml --migrate
.venv/bin/python -m appsec.cli policy validate examples/policies/organization.yaml
.venv/bin/python -m appsec.cli policy resolve \
  --policy examples/policies/organization.yaml --policy examples/policies/application.yaml \
  --application example --environment production --business-unit platform --team web
.venv/bin/python -m appsec.cli policy diff \
  examples/policies/organization.yaml examples/policies/application.yaml
.venv/bin/python -m appsec.cli policy simulate \
  --policy examples/policies/organization.yaml --policy examples/policies/application.yaml \
  --application example --environment production --business-unit platform --team web \
  --run runs/policy-demo/run.json --at 2026-12-05T00:00:00Z
pin=$(cat runs/policy-demo/pin.txt)
.venv/bin/python -m appsec.cli policy pull --source runs/policy-demo/bundle.json \
  --pin "$pin" --cache runs/policy-demo/cache
.venv/bin/python -m appsec.cli policy pull --offline --pin "$pin" --cache runs/policy-demo/cache
.venv/bin/python -m appsec.cli policy show --pin "$pin" --cache runs/policy-demo/cache
.venv/bin/python -m appsec.cli policy list --cache runs/policy-demo/cache
.venv/bin/python -m appsec.cli policy history --cache runs/policy-demo/cache
```

`list`/`history` enumerate locally cached bundles; hosted version history is in the workspace/API. All commands emit JSON, exit 0 on successful computation and 2 on input/tool/conflict error. Simulation itself does not block a gate. For a gate-producing evaluation of already saved evidence:

```bash
.venv/bin/python -m appsec.cli policy evaluate \
  --bundle runs/policy-demo/bundle.json --pin "$pin" \
  --run runs/policy-demo/run.json --at 2026-12-05T00:00:00Z \
  --application example --environment production --business-unit platform --team web
# Observed exit 1, decision.gate=block; exit 0 means allow, exit 2 means error.
```

This is an additive ninth command. It requires a verified pinned bundle, reevaluates sanitized saved evidence through the existing engine and emits a versioned receipt. Supply independently trusted approvals via `--approvals` if referenced exceptions should be considered. To reproduce a decision, retain the bundle, original run, explicit timestamp, approval snapshot and matching executable. Run the same command offline.

## Hosted demonstration and deployment

```bash
# Existing dependency setup from docs/local-development.md applies.
npm --prefix web ci
bash scripts/local.sh
# http://localhost:4180 — development-only admin / local-admin
# Policy workspace: configure evidence sources, choose/edit a template, save draft.
# Author requests review; sign in as approver and approve the exact revision.
# Sign in as admin to publish; developer previews/simulates an inherited proposal.

# Fresh disposable stack, Keycloak browser flow and restore drill:
bash scripts/local.sh demo
```

`web/tests/policy.spec.ts` implements the full scenario: admin registers a synthetic application and uploads an allowed run; the organization baseline is independently reviewed/published; developer previews an inherited stricter policy and sees a block; reviewer approves; admin publishes; the original run remains allowed. `scripts/local.sh demo` generates the required fixtures before the browser suite. The operations browser suite additionally checks YAML/visual synchronization with synthetic API responses.

Apply migration 006 before starting the new production API/worker. Reapply `deploy/runtime-grants.sql` after owner migrations. Published content and review tables get INSERT/SELECT only; mutable drafts and active pointers receive limited writes. Migrations 001–005 are unchanged. Existing rollback/backup deployment instructions still apply.

## Observed verification

```bash
PATH="/tmp/m5tools:$PATH" bash scripts/quality.sh
bash scripts/demo-policy.sh
bash -n scripts/*.sh
bash scripts/test-postgres.sh
(cd web && npx playwright test --config playwright.operations.config.ts)
git diff --exit-code -- appsec/core.py appsec/milestone2.py appsec/catalog.py
```

- Baseline: 58 Python tests discovered, 49 passed, nine database skips; ten Rego tests passed.
- Current full suite: **75 discovered, 63 passed, 12 database-dependent skips**. Includes inheritance ordering/conflicts/source attribution, migration from v1, evidence narrowing, exception expiry, simulation immutability, bundle tampering, offline pin/cache behavior, editor scalar/comment synchronization, stale/self-review rejection, revoked reviewer checks, catalog/schema and CLI contracts.
- **Ten Rego tests passed**; Ruff, Python compilation, shell syntax and TypeScript/Vite production build passed. Historical evaluator source comparison passed.
- All eight requested CLI commands succeeded. The added pinned gate evaluation returned the expected blocking exit 1. No synthetic source or scanner matches were introduced into evaluation output.
- Real PostgreSQL migration, independent-role lifecycle, concurrent publication, scheduled publication and database immutability tests are present but **skipped here**: Docker socket access is denied. The SQL/API concurrency claims are implemented, not locally integration-certified.
- Browser tests are implemented but **not locally verified**: the Vite listener is rejected with EPERM. The full Keycloak/Docker demo and production image rebuilds remain unverified in this environment.
- npm registry access failed with EAI_AGAIN. No new unresolvable frontend dependency or CDN fallback was introduced.

## Remaining limitations and readiness

Run the new database/browser acceptance tests on a disposable Docker-enabled host before promotion. Scheduled publication/recovery and concurrent publishing need that verification. The minimal editor is usable but not a Monaco language service. Template source availability is explicitly attested, not discovered. Simulation handles one repository per request, up to 100 saved runs, not an organization-wide capacity forecast. Version history uses bounded offset pagination; immutable bundles are explicitly pinned.

The existing mandatory v2 CI check is not silently changed by v3 authoring. To use v3 requirements in CI, distribute trusted bundle pins and call advanced pinned evaluation; do not strip the evidence constraints by exporting just its v2 projection. Automatic fleet distribution, signed bundles, full structural visual editing and native v3 receipt ingestion are not claimed. GitHub checks, live Semgrep and external identity/collector configuration retain earlier verification limits.

Ready for integration/staging qualification and further development; not an unconditional production certification. Suggested commit message (without milestone wording):

```text
feat(policy): add hierarchical authoring, reviewed publication and pinned bundles
```

Full changed-file inventory: [milestone-7-files.txt](milestone-7-files.txt).
