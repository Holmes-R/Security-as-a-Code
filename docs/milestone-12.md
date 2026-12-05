# Milestone 12 — Multi-cloud governance

## Delivered architecture

The module assesses authorized sanitized exports, not live cloud state. AWS, Azure, Google Cloud and Kubernetes share a provider-neutral contract. Configuration facts, provider assessments, reviewer judgments and certification status remain distinct.

- appsec/cloud.py: strict evidence/policy contracts, normalization/digests, deterministic assessment, comparison and recommendations.
- appsec/cloud_api.py: tenant/account authorization, imports, immutable policies/evaluations, approved baselines, mappings, review/verification and reports.
- Migration 011: indexed account inventory and immutable history, using existing migrations, pooled connections and transaction boundaries.
- web/src/Cloud.tsx: inventory, environment filter, coverage/adoption, freshness, ownership, history, review queue and JSON/CSV exports.
- Cloud mappings reference existing compliance framework requirements. Existing audit history records imports, policy changes, baseline/mapping approvals, change reviews and verification.
- Existing Git/OPA contracts, fingerprints and CLI remain unchanged. Cloud results use the deterministic cloud-governance-1 evaluator and do not silently become Git CI gate controls.

No cloud modification API is included. Recommendations bind an external change-management reference, independent approval and evidence-based verification. Existing Django Git plans remain scoped to Django; cloud records are not sent to that writer.

## Accounts and authorization

Accounts store provider, account identifier, organization, owner, environment, region, category collection preferences, maximum freshness interval, optional operator integration key, status and last synchronization.

Organization manage permission registers/imports/collects and creates policy versions. Request permission evaluates and requests changes. Approve permission approves baselines/mappings and reviews/verifies changes. Auditors may read/export. All detail, history, comparison, review and export endpoints enforce organization/account ownership; account-scoped IDs cannot be substituted across accounts.

IaC imports additionally check repository permission, organization and application identity. Detail operations conservatively require read permission for every repository represented in an account's imported IaC snapshots. Inventory metadata is organization-readable; overview metrics omit inaccessible histories. Finer cloud-resource grants are not implemented.

## Versioned evidence

Published JSON Schemas:
- appsec/cloud-evidence-v1.schema.json
- appsec/cloud-policy-v1.schema.json

Evidence version 1 includes snapshot ID, provider/account/environment, explicit collection scope, categories, collection/expiry timestamps, source kind, collector version, completion status, full-inventory declaration, resources, optional IaC association and integrity digest.

Allowlisted facts: owner alias, tag keys (never tag values), classification enum, encryption/backup/logging booleans, retention days, region, access-review and continuity-exercise timestamps. No raw documents, credentials, source snippets or arbitrary configuration fields are accepted. Use opaque references if names themselves are sensitive: a schema cannot identify a secret deliberately put in an identifier field.

Sources are configuration_export, provider_report and synthetic. IaC tools are terraform, kubernetes, cloudformation and helm, with application/repository IDs, full commit SHA and matching environment. These are report associations, not execution of IaC or repository code.

Integrity is SHA-256 of canonical normalized JSON, including defaults and excluding the integrity field. Dates require timezones. Import rejects tampering, duplicate resources/categories, incomplete full-inventory claims, future collection times, account/environment mismatch and excessive freshness intervals. Identical snapshot-ID/content retries reuse the record; changed content returns 409.

A digest verifies consistency, not authenticity. Authorized exporters are trusted to describe state and completeness truthfully. The application does not independently discover resources.

Seal an already sanitized JSON export:

~~~bash
.venv/bin/python scripts/cloud-export.py examples/cloud/aws.json /tmp/aws-cloud.json
~~~

This rejects unsupported/duplicate fields and logs no input values. It is not a native provider export parser or a general-purpose secret scrubber.

## Governance semantics

| Category | Parameters | Inspected condition |
|---|---|---|
| Asset ownership | none | Owner alias present |
| Resource tagging | required values | Required tag keys present |
| Data classification | allowed values | Classification permitted |
| Encryption | none | encrypted = true |
| Backup | none | backup_enabled = true |
| Retention | minimum days | Retention meets minimum |
| Approved regions | allowed values | Region permitted |
| Logging | none | logging_enabled = true |
| Access review | maximum days | Review within interval |
| Business continuity | maximum days | Exercise within interval |

Missing facts/categories, incomplete/unavailable collection, future evidence and expired evidence produce unknown. Freshness is exactly collected_at <= evaluation_time < expires_at. Evidence expires at the boundary; review/exercise intervals also have an exclusive upper bound. Configuration facts do not establish backup restorability or effective deployed encryption.

Provider judgments are independently labeled provider_assessment. They are usable only when assessment_policy_digest matches the entire normalized policy, including revision and parameters. An unbound or mismatched reported pass remains unknown. Reported judgments cannot bypass freshness or completion checks.

Coverage = passing resource/category pairs / all evaluated resource/category pairs. Unknowns remain in the denominator. Empty inventories produce unknown collection/category rows, never a vacuous pass. Outcome is satisfied only when all pairs pass, unsatisfied when any fail, otherwise unknown. Certification is always not_determined.

Policies are immutable account-specific versions, separate from hierarchical application policies. Identical key/revision retries are safe; conflicting content returns 409. Cloud categories are not automatically added to the historical scanner catalog.

## History, drift and change management

Evaluations retain policy body/digest, engine version, evidence digest, evaluation timestamp, results and explicit denominators. Historical reports return the stored decision; new evaluations apply current freshness without rewriting history.

Baseline approval requires a stored satisfied evaluation. Comparisons require matching provider/account/environment/scope/category set and non-reversed chronology.

| Classification | Meaning |
|---|---|
| configuration_changed | New resource or changed exported configuration |
| ownership_changed | Resource owner differs |
| policy_changed | Normalized policy differs |
| resource_retired | Missing resource; both inventories must declare complete/full |
| evidence_expired | Later snapshot is expired at comparison time |
| collection_unavailable | Partial/unavailable collection or future evidence |

Multiple changed inputs flag uncertain cause. These are observed differences, not causal diagnoses. Ownership changes currently take precedence over other configuration differences on the same resource. An approved historical baseline does not make old evidence fresh.

A failed result yields a recommendation. Change requests bind evaluation, resource, category and external workflow reference. Another actor must approve/decline the pending request. Approval makes no cloud write and cannot close a change. Operators execute real modifications through their separately authorized workflow.

Verification requires a different, complete, fresh snapshot collected after both approval and the original evaluation; matching account/environment/scope/categories; unchanged original policy digest; and a passing result for the exact resource/category recomputed with the original requirements. Failed or unknown verification leaves the change open. Successful verification records its immutable evaluation reference. Shared audit history provides the approval/verification timeline.

## Compliance and dashboard

Reviewer-approved cloud mappings reference existing organization framework requirements with mandatory justification. They are explicitly partial mappings and do not overwrite independent compliance assessments or claim framework satisfaction.

Cloud governance provides paginated inventory/history, environment filters, resource ownership, freshness, evaluation tables, JSON/CSV exports, baselines/comparison, compliance mappings and review actions. Permissions are enforced in the backend independently of buttons.

Metrics are explicitly scoped to authorized accounts on the current inventory page:
- Policy adoption: accounts with at least one configured policy / authorized accounts. This is not deployed active-policy adoption.
- Freshness: accounts whose newest collected snapshot is complete/fresh / authorized accounts.
- Historical coverage: passing pairs / evaluated pairs from latest stored evaluations. These describe their evaluation times.
- Outstanding actions: pending or approved/unverified changes.

JSON reports include policy, timestamps, engine and certification status. CSV labels configuration versus provider-assessment basis, includes evidence references and guards spreadsheet-formula prefixes. Import/authoring operations use documented JSON forms rather than dedicated visual forms for every operation.

## Local setup and demonstration

Use existing local-development prerequisites. No cloud credentials are needed.

~~~bash
.venv/bin/python scripts/demo-cloud.py
.venv/bin/python -m unittest discover -s tests -p test_cloud.py -v
bash scripts/local.sh start
# Open http://localhost:4180 → Cloud governance.
~~~

The offline demo uses a fixed evaluation time on 5 December 2026. Each provider initially passes ten categories; an encryption regression becomes unsatisfied with configuration_changed and coverage 9/10 (90%). No network or cloud writes occur.

Development startup applies migration 011. Production must run existing owner migrations and reapply deploy/runtime-grants.sql before using runtime API credentials. No new dependencies or services are required.

With an existing local administrator token and organization ID:

~~~bash
curl --fail-with-body -X POST "http://localhost:4180/api/v1/orgs/$ORG/cloud/accounts" \
 -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
 --data '{"provider":"aws","account":"synthetic-aws","owner":"security-team","environment":"production","region":"region-approved","categories":["asset_ownership","resource_tagging","data_classification","encryption","backup","retention","approved_regions","logging","access_review","business_continuity"],"freshness_hours":24}'

# Set ACCOUNT to the returned ID.
curl --fail-with-body -X POST "http://localhost:4180/api/v1/orgs/$ORG/cloud/accounts/$ACCOUNT/snapshots" \
 -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
 --data-binary @examples/cloud/aws.json
curl --fail-with-body -X POST "http://localhost:4180/api/v1/orgs/$ORG/cloud/accounts/$ACCOUNT/policies" \
 -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
 --data-binary @examples/cloud/policy.json
~~~

POST evaluations with snapshot_id and policy_id from these responses, using the dashboard JSON form or the same authenticated curl pattern. Fixtures expire on 6 December 2026: later hosted assessments correctly return unknown. For a fresh synthetic demonstration update collected_at, expires_at and snapshot_id, then reseal. Never falsely redatestamp a real export.

All account endpoints are under /api/v1/orgs/{org}/cloud/accounts/{account}:
- GET history?kind=snapshots|policies|evaluations|baselines|mappings|changes&offset=0.
- GET report?evaluation_id=UUID&format=json|csv.
- POST evaluations: snapshot_id, policy_id.
- POST baselines: evaluation_id.
- POST compare: baseline_id, evaluation_id.
- POST mappings: requirement_id, category, justification.
- POST changes: evaluation_id, resource, category, workflow_reference.
- POST changes/UUID/review: approve (boolean), using an independent approver.
- POST changes/UUID/verify: evaluation_id referring to fresh verification.

## Approved provider integrations

Imports work without integrations. For on-demand collection, mount an operator-owned registry file in the API and set APPSEC_CLOUD_REGISTRY to its path. Registrations select a key, never a caller-supplied endpoint/token.

~~~json
{
  "local-aws": {
    "organization": "ORGANIZATION_UUID",
    "provider": "aws",
    "account": "synthetic-aws",
    "mode": "mock",
    "scope": "synthetic-inventory",
    "fixture": "/app/examples/cloud/aws.json"
  },
  "approved-exporter": {
    "organization": "ORGANIZATION_UUID",
    "provider": "azure",
    "account": "APPROVED_SUBSCRIPTION_ID",
    "mode": "gateway",
    "scope": "approved-export-scope",
    "url": "https://operator-gateway.example.invalid",
    "credential_reference": "APPSEC_CLOUD_GATEWAY_TOKEN"
  }
}
~~~

Set integration_key on account registration. POST collect reads a mock fixture or performs one authenticated GET /snapshot. Live collection requires APPSEC_ENABLE_CLOUD_COLLECTION=true. Existing secret references supply credentials; the reused HTTPS transport refuses redirects, bounds timeout to 15 seconds and response size to 1 MiB, and sanitizes errors. Provider/parse failures create unavailable evidence and visible failure status. Successful snapshot retries deduplicate; failed attempts are separately recorded. No new scheduled collector is installed.

Real accounts require an approved exporter:
- AWS: restrict to the registered account and intended read-only configuration/compliance scope.
- Azure: restrict to the registered subscription and intended resource scope.
- GCP: restrict to the registered project/organization scope.
- Kubernetes: namespace/resource-scoped read access; exclude Secret objects and credential-bearing configuration.
- All: normalize to the published schema; omit secrets/tag values/raw documents; preserve accurate scope/collector/timestamps; bind provider judgments to the policy digest; secure the gateway.

Native SDK collectors and provider IAM/RBAC manifests are not bundled. Operators must review exact exporter permissions. Do not give the governance API cloud-write credentials. No live cloud account or external resource was used in verification.

## Tests and qualification

~~~bash
.venv/bin/python -m unittest discover -s tests -q
.venv/bin/ruff check appsec tests scripts
.venv/bin/python -m compileall -q appsec tests scripts
npm --prefix web run build
.venv/bin/python scripts/demo-cloud.py
.venv/bin/python scripts/cloud-export.py examples/cloud/aws.json /tmp/cloud-resealed.json
PATH="$PWD/.venv/bin:$PATH" bash scripts/test-postgres.sh
(cd web && npx playwright test -c playwright.operations.config.ts)
~~~

Observed on 5 December 2026:
- Before changes: 102 tests; 86 passed, 16 prerequisite skips.
- Final available regression: 116 tests; 99 passed, 17 prerequisite skips; 2.998 seconds.
- Cloud tests: 13 passed, one disposable PostgreSQL test skipped.
- Ruff, compilation, TypeScript and Vite build passed; 37 frontend modules.
- Four-provider demo and resealing passed with zero external calls/writes.
- Database verification blocked by Docker socket permission denial.
- Playwright could not start its configured web server; browser checks are not counted as passed.
- OPA/Gitleaks remain unavailable. Their historical source files were not modified.
- The initial full regression found an OpenAPI model-name collision; names were prefixed to preserve existing contracts and the full rerun passed.

Tests cover normalization/integrity, four providers, IaC tools, expiry/partial/missing evidence, exact expiry boundary, bound provider reports, drift, historical replay, account denial/mismatch, duplicate/conflicting imports, error redaction, reports, independent review and matching verification. Mock collection errors make no network calls. Disposable database and synthetic browser tests are included but unverified here.

Remaining limitations: no native SDK collectors, direct cloud writes, automated collection schedules or automatic framework certification. Cloud mappings do not populate manual assessment history. External workflow references are recorded but not reconciled with a ticket provider. Cloud records reuse shared authorization/audit mechanisms, not Django plan payloads. Immutable cloud records follow database backup/retention procedures; there is no cloud-specific purge job. Production qualification requires database/browser execution and explicitly authorized exporter validation.

## Changed files

Created: appsec/cloud.py, appsec/cloud_api.py, appsec/cloud-evidence-v1.schema.json, appsec/cloud-policy-v1.schema.json, appsec/migrations/011_cloud.sql, web/src/Cloud.tsx, tests/test_cloud.py, scripts/demo-cloud.py, scripts/cloud-export.py, examples/cloud/{aws,azure,gcp,kubernetes,policy}.json, and this report.

Updated: appsec/hosted.py, deploy/runtime-grants.sql, web/src/main.tsx, web/tests/operations.spec.ts, README.md, docs/architecture.md, docs/implementation-status.md, docs/local-development.md and docs/testing.md.
