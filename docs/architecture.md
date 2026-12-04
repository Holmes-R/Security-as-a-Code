# How a decision reaches the dashboard

The version 1 CLI validates YAML in `core.py`, binds evidence to a commit and invokes OPA with `policy.rego`. Its audit output supports local replay. The version 2 CLI uses `milestone2.py` for policy resolution, multi-control evaluation and time-sensitive exceptions. Use `appsec decide` to produce the version 2 snapshot accepted by the hosted API. A v1 evidence record can supply the secrets control inside that snapshot.

## Hosted runs

CI submits the snapshot to `POST /api/v1/ci/runs`. FastAPI checks repository ownership, validates the snapshot and its approvals, and replays the decision. A repository-scoped external ID maps to a UUID in append-only history. Identical uploads reuse the stored record. Conflicting content returns HTTP 409. Run details restore the external ID.

The browser reaches OAuth2 Proxy, Keycloak, Nginx and FastAPI. The API checks membership and role before returning application, policy, exception or run records. The dashboard lists 20 runs at a time and requests one extra row to detect the next page. It filters on the server and keys each response by screen, organization, repository and query.

## Scheduled observations

A manager assigns a published organization policy to a repository environment. The worker locks one schedule at a time. A failed transaction rolls back its state, observations and timeline together. The next poll can retry it while other schedules continue. Each scheduled run appears in history under `scheduled-<run_id>`. Findings link to the last failing observation and, once closed, the verification observation.

The local Git provider edits a supported static HSTS assignment after a separate reviewer approves the plan digest. The provider supplies the merged revision. A matching fresh observation must pass before the finding closes. See [the remediation workflow](../MILESTONE4.md) for the state transitions.
