# Enterprise integrations

The integration framework, registry, queue, API, dashboard, mock providers and CI examples are implemented. **This is not complete live-provider feature parity across every named system.** The matrix and limitations below identify incomplete workflows. No live notifications, tickets, repositories or pull requests were created during implementation or verification.

## Architecture and trust

`enterprise.py` defines a transport protocol, capability discovery and provider request adapters. `enterprise_api.py` registers organization-scoped connections against an operator-controlled JSON registry. Only registry keys are accepted from users; endpoints and credential references cannot be supplied in event requests. Existing `config.secret()` resolves mounted/file/reference credentials at request time. No credential values are stored in SQL or returned to the browser.

Migration 009 adds connections, unique event-key deliveries and append-only delivery history. Manage permission controls registration, repository mapping, enqueue, health, disconnection and retry; read permission controls catalog/history. Repository registration checks upstream access first, then reuses existing hosted application registration. Every delivery rechecks both the connection creator's and enqueue actor's current organization permissions. Disconnection cancels queued/retry work. Secrets, scanner matches, source snippets, provider error bodies and arbitrary event fields are not logged or exported.

Events use an allowlist: policy publication, failed evaluation, drift, approval request, expiring exception/evidence, verified remediation and scheduled report ready. Subscriptions are configured at registration. Producers explicitly enqueue references through the API; automatic subscription to every existing business event is not wired. Notification preferences are connection-level subscriptions, not per-user channels.

The existing worker processes deliveries under transaction locks with SKIP LOCKED. Retryable transport/429/server failures use exponential delay, capped at 900 seconds, maximum five attempts. Nonretryable authorization/configuration errors become dead letters. Delivery history records status, attempts, sanitized error code and remote identifier. The same event key/content returns the original delivery; conflicting content returns 409. Provider requests carry the delivery ID as an idempotency key. This does **not** guarantee remote exactly-once behavior where a provider ignores that key or the database commit fails after a successful request; native ticket reconciliation still needs implementation.

## Capability matrix

| Integration | Implemented adapter path | Remaining provider-specific work |
|---|---|---|
| GitHub | Repository read/registration, commit status, issue create/assignment/verified closure | Live verification; account-specific assignment configuration |
| GitLab | Project read/registration, commit status | Remediation MR writer and issue lifecycle |
| Bitbucket | Repository read/registration, build status | Remediation PR writer; configurable build URL |
| Azure DevOps | Repository read/registration, commit status | Project/base-URL qualification, remediation PR writer |
| Jira | Issue creation and assignment request shapes | Configured transitions required for closure; adapter fails explicitly without them |
| GitHub Issues | Issue create/assignment/closure request shapes | Remote issue search/reconciliation and inbound status synchronization |
| ServiceNow | Incident create/assignment/closure request shapes | Instance-specific fields, workflows and verified close-code mappings |
| Slack | chat.postMessage request | OAuth scope/channel verification |
| Teams | JSON notification through operator endpoint | Tenant-specific workflow endpoint/authentication qualification |
| Email | Configured organization mail-gateway `/messages` contract | An actual SMTP/Microsoft Graph/provider gateway must be supplied; no SMTP client is bundled |
| Managed webhook | Versioned event/reference/delivery ID | Endpoint-specific authentication and live receiver verification |
| Keycloak | Existing validated OIDC plus read-only groups adapter | Production realm/identity federation configuration |
| SCIM | Read-only Groups capability | User/group pagination, deprovisioning and inbound SCIM provisioning API are not implemented |

Existing approved Django remediation uses `git_provider.py` and existing posture API review/base/digest checks. GitHub and local Git implementations are retained; the enterprise framework does not grant a bypass or implement GitLab/Bitbucket/Azure remediation writers. Policy retrieval/distribution uses the existing trusted versioned policy bundles and explicit pins. New source-control connectors do not write candidate policy configuration.

A closure request must reference a persisted closed finding with a passing merged-revision verification. A caller-supplied “pass” cannot authorize API closure. Connector contracts also reject unverified close payloads. A ticket write or external issue close cannot close a platform finding.

## Identity

OIDC remains the existing Keycloak issuer/client-validated sign-in path. SAML must be federated through Keycloak; the API continues to validate Keycloak-issued OIDC access tokens. The application does not implement its own SAML parser. Existing organization onboarding is retained.

`enterprise_identity.synchronize` applies an operator-approved group-to-organization-role mapping in the caller transaction, rejects conflicting mappings and rejects platform-admin escalation. It records role changes through existing audit. It is a service interface, not an automatic SCIM sync loop; it does not revoke unmapped memberships or provision organizations automatically. Deployers must supply trusted directory subjects/group snapshots and invoke it from their controlled synchronization process. These missing lifecycle pieces prevent claiming full enterprise identity provisioning.

## Configuration and local demonstration

```bash
export APPSEC_ENTERPRISE_REGISTRY="$PWD/examples/integrations/registry.mock.json"
.venv/bin/python scripts/demo-integrations.py
# All 13 connector kinds use MockTransport. Output reports external_calls: 0.
```

For the dashboard, mount the same registry in API and worker, set the environment variable there, migrate and start the existing local stack. Open http://localhost:4180 → Integrations. The checked-in mock registry is scoped to the seeded example organization. Register its key, select event subscriptions and check configuration/health. Notification health reports “configured”, not a successful test send. Delivery history shows sanitized status/errors and dead-letter retry.

For a live deployment, an operator creates a registry entry with `organization`, `kind`, `mode: live`, `resource`, `url` and `credential_reference`, and explicitly sets `APPSEC_ENABLE_EXTERNAL_DELIVERY=true`. Default behavior refuses live delivery. Supply narrowly scoped repository/issue/chat permissions through the existing secret manager. Endpoint URLs must be HTTPS, have no user/password/query/fragment, and should point to approved provider or gateway endpoints. Redirects are refused. Requests have a 15-second timeout and a 1 MiB response cap. Operator registry trust is essential: this is not a general untrusted URL proxy.

Apply migration 009 with owner credentials, then reapply runtime grants. Existing migration checksums and evaluator files are preserved. Run the worker for queued delivery. Local mock delivery state is process-memory only; persistent queue state remains PostgreSQL. Mock restarts are not proof of remote reconciliation.

## CI examples

`examples/integrations/` contains GitHub Actions, GitLab CI, Jenkins and Azure Pipelines invocation examples. They assume a separately trusted evaluator runner/image and trusted pin/configuration. The candidate repository must not provide or override these values. Repository administrator protected workflow/rules settings are still required.

`scripts/integration-ci.sh` retrieves a pinned bundle, evaluates already saved sanitized evidence offline, retains the decision receipt and optionally retries uploading the existing v2 run five times. Required variables: `APPSEC_POLICY_PIN`, `APPSEC_POLICY_SOURCE`, `APPSEC_SAVED_RUN`, `APPSEC_APPLICATION`, `APPSEC_ENVIRONMENT`; uploads additionally use existing `APPSEC_API_URL` and `APPSEC_CI_TOKEN`. The wrapper preserves the evaluation gate exit. Upload failure returns 2 and leaves artifacts for later delivery. This wrapper does not collect scanners itself; run existing trusted collectors first. Advanced receipts are not accepted by legacy v2 CI ingestion.

Examples are deployment scaffolding, not portable turnkey pipelines: configure trusted images/runners, credentials, artifact retention and workflow protection. The GitHub example intentionally creates no external resources or events. No pipeline was run against a live service here.

## Verification

Commands executed:

```bash
.venv/bin/python -m unittest discover -s tests -q
.venv/bin/ruff check appsec tests scripts
npm --prefix web run build
bash -n scripts/integration-ci.sh
.venv/bin/python scripts/demo-integrations.py
git diff --check
```

Observed: **90 Python tests discovered, 75 passed, 15 skipped**. Ruff, TypeScript checking and Vite production build passed. The added contracts exercise every connector with an injected mock transport, duplicate keys, conflicting submissions, organization denial, timeouts/unavailable/revoked providers, redaction, verified closure and identity role escalation prevention. They do not certify provider API schemas end-to-end.

OPA/Gitleaks are unavailable in this environment; the dependent tests skip and standalone Rego checks cannot run. PostgreSQL migration/queue contention and browser integration remain unverified because the local environment lacks authorized Docker/listener access. No live HTTP transport request was made by the tests or demonstration. Registry/catalog capabilities describe implemented request adapters, not a claim of complete provider certification.

## Remaining acceptance work

Before production, add native provider reconciliation for ambiguous remote successes, full ticket assignment/status inbound sync, configured Jira/ServiceNow closure transitions, the missing remediation providers, automated business-event producers, per-user notification preferences, and complete directory/SCIM provisioning/deprovisioning. Validate provider contracts against explicitly authorized disposable sandboxes, and test migration, retry/recovery and permissions against PostgreSQL. External integration behavior remains unverified. Do not treat the current implementation as completion of every requested enterprise workflow.
