# Milestone 3: hosted investigation

The hosted application is additive. Offline `appsec audit`, `decide`, `evaluate` and `replay` keep their existing behavior and formats. The API consumes Milestone 2 version 2 runs, including unchanged version 1 Gitleaks evidence inside them. It reconstructs and replays the run using the existing core before accepting it. No hosted service is required to evaluate locally.

## Local setup

Requirements: Docker Engine/Compose with daemon access, network access for container and package downloads, Python 3.11+, Node 22+ for browser testing. These commands use only local containers and a disposable database. The Compose passwords and users are deliberately public development fixtures; bind the published ports only to localhost as configured.

```bash
docker compose up --build -d
docker compose ps
# Wait for api to become healthy. Keycloak can take a minute on first startup.
docker compose exec -T api python - < scripts/seed-hosted.py
```

Open **http://localhost:4180**. Local Keycloak is at http://localhost:8080. No external identity-provider account is required for this development deployment.

| Login | Password | Membership |
| --- | --- | --- |
| admin | local-admin | Example organization, admin |
| developer | local-developer | Example organization, developer |
| approver | local-approver | Example organization, approver |
| outsider | local-outsider | Other organization, admin |

Sign in as admin. In Applications, register name `web-demo` and repository identity `demo/web`. View its runs. The policy/exception screen acts on that selected repository. To change users, use a separate browser profile/private context or sign out of Keycloak as well as the proxy session; the sign-out link clears the application session, not the identity provider's SSO session.

## First CI upload and investigation

Generate a sanitized, synthetic blocked run using the existing engine:

```bash
source .venv/bin/activate
python -m pip install -e .
PYTHONPATH=. python scripts/hosted-fixture.py
```

This fixture deliberately has a Semgrep finding and no exception. It is a UI demonstration, not a fresh scan of a real commit. For real CI, use trusted collectors and the existing Milestone 2 `decide --out saved-run.json` command instead.

Using the browser's authenticated same-origin console, issue a repository-scoped credential (the dashboard does not display or persist CI tokens). Find the registered repository ID from `GET /api/v1/orgs/20000000-0000-0000-0000-000000000001/applications`:

```javascript
const apps = await (await fetch('/api/v1/orgs/20000000-0000-0000-0000-000000000001/applications')).json();
const repositoryId = apps.find(a => a.repository === 'demo/web').repository_id;
const credential = await (await fetch(`/api/v1/repositories/${repositoryId}/credentials`, {method:'POST'})).json();
// Copy credential.token directly into the local environment or CI secret store;
// do not print it to logs or commit it. It is returned only once.
```

Set `APPSEC_CI_TOKEN` from that one-time response in your shell without printing it (for example, `read -rsp 'CI token: ' APPSEC_CI_TOKEN; export APPSEC_CI_TOKEN`). Then:

```bash
export APPSEC_API_URL=http://localhost:4180
python scripts/upload-run.py runs/hosted-blocked.json
```

Return to Applications → View runs for web-demo → web-blocked. The detail shows gate BLOCK, repository and commit, each original control decision, sanitized evidence, effective policy/provenance, exception snapshot, evaluator bundle hash and suggested next steps. Export uses the same authorization as detail. A policy publication or exception approval does not retroactively rewrite historical decisions.

If the API is unavailable, keep the saved run and retry the uploader later. Upload errors do not change the local gate. CI should use the local decision exit code for its gate and retain the sanitized run separately. Supply the uploader token through a CI secret, never a command-line argument or `set -x` shell. The uploader prints only status, run ID and gate. The server accepts completed **evaluations**, including UNKNOWN results with incomplete scanner evidence.

## Identity and authorization

OAuth2 Proxy 7.15.6 integrates Keycloak 26.8.2 through OIDC authorization-code sign-in with nonce and PKCE. It forwards an access token, not a browser-chosen username. FastAPI independently checks RS256 signature through JWKS, issuer, expiry, issued-at, subject and Keycloak authorized-party/client ID. Membership comes from PostgreSQL and is checked for every relevant operation; IdP role claims cannot grant tenant membership. Only the gateway and Keycloak have localhost ports; API, web and PostgreSQL are not published. Keep that boundary in a nonlocal deployment. The API checks write origins, JSON schemas and a 2 MiB body limit; Nginx also enforces the body limit. React escapes displayed values and the dashboard uses a restrictive content security policy.

| Role | Read list/detail/export | Register apps, manage policies/CI credentials | Request exception | Approve/reject another user's exception | Manage memberships |
| --- | --- | --- | --- | --- | --- |
| developer | yes | no | yes | no | no |
| manager | yes | yes | yes | no | no |
| approver | yes | no | yes | yes | no |
| admin | yes | yes | yes | yes | yes |

An authenticated user may create an organization and becomes its admin; this grants no access to existing organizations. Membership grants require an existing organization's admin and an exact IdP subject. There is no email-domain auto-enrollment. Cross-organization operations return 403; nonexistent resources return 404. Anonymous API identities return 401 (the gateway normally redirects browsers to sign-in). All repository resources are authorized through repository → application → organization, including exception and credential writes. Application lists, policy lists/detail, run lists/detail/export and approved-exception exports use the same organization membership rules.

For external deployment, supply:

- A Keycloak OIDC realm/client with a confidential client secret, exact redirect URI `https://YOUR_HOST/oauth2/callback`, authorized-code flow, email/profile scopes, nonce/PKCE support, RS256 access tokens and the expected `azp` client claim. Disable development password grants and remove all example users. Other IdPs require adapting the explicit client/audience check rather than blindly accepting their tokens.
- The public issuer, reachable JWKS URI and client ID in API configuration; client secret, login/redeem endpoints, issuer/JWKS, redirect URL and a newly generated 32-byte cookie secret in OAuth2 Proxy configuration. The API needs no OIDC client secret.
- HTTPS, `cookie_secure=true`, a production identity database, real database credentials and least-privilege runtime/migration roles. Set PUBLIC_URL to the exact browser origin. Use a secret store/mounted secrets rather than committing values. Disable anonymous organization creation at an external gateway if your deployment requires invitation-only onboarding.
- Real subject memberships through the admin API or an explicit administrator bootstrap. The included seeding script is for the imported local realm only.

The split localhost/internal OIDC endpoints in the example avoid requiring host-file changes. Discovery is disabled and the login, redeem and JWKS URLs are explicit. See the maintained [OAuth2 Proxy configuration](https://oauth2-proxy.github.io/oauth2-proxy/configuration/overview/), [Keycloak OIDC integration](https://github.com/oauth2-proxy/oauth2-proxy/blob/master/docs/docs/configuration/providers/keycloak_oidc.md), and [Keycloak container guide](https://www.keycloak.org/server/containers).

## API and persistence

The authenticated API schema is available at `/openapi.json` through the gateway. Major routes:

| Route | Purpose |
| --- | --- |
| GET /api/v1/me | Identity and authorized organizations/roles |
| POST /api/v1/organizations | Create an organization |
| GET, PUT /api/v1/orgs/{org}/memberships | Admin membership management |
| GET, POST /api/v1/orgs/{org}/applications | Application/repository registration and list |
| GET, POST /api/v1/orgs/{org}/policies | Immutable validated policy versions |
| GET /api/v1/orgs/{org}/policies/{id} | Scoped policy version |
| GET /api/v1/repositories/{repo}/runs | Latest 200 runs |
| GET /api/v1/repositories/{repo}/runs/{run}[/export] | Full traceable sanitized snapshot |
| GET, POST /api/v1/repositories/{repo}/exceptions | Requests and status |
| POST /api/v1/repositories/{repo}/exceptions/{id}/review | Approve/reject once; no self-approval |
| GET /api/v1/repositories/{repo}/exceptions/export | Approved snapshot for trusted CI configuration |
| GET, POST /api/v1/repositories/{repo}/credentials | Credential metadata / one-time token creation |
| POST /api/v1/repositories/{repo}/credentials/{id}/rotate | Revoke old and issue new atomically |
| DELETE /api/v1/repositories/{repo}/credentials/{id} | Revoke immediately |
| POST /api/v1/ci/runs | CI-only ingestion using Authorization: Bearer token |

Tokens contain 384 random bits; only SHA-256 digests are stored. Tokens authorize one registered repository, deriving its organization through its application. Payload repository mismatches are rejected. CI cannot create memberships, policies or approvals. Every uploaded exception must match a separately approved database snapshot for that repository, including approver. Expired approvals remain in immutable historical snapshots and are evaluated at the original time. Accepted run policies are claims by the trusted repository CI; the server replays them but does not automatically enforce the latest published hosted policy. Administrators must feed published policies and approval exports to CI from their trusted configuration source. A hosted publication does not silently replace an uploaded effective policy.

Identical retry content is safe. A changed payload with the same repository/run ID returns 409. External IDs are namespaced by registered repository into internal UUIDs before calling the existing history ingestion code, so two tenants may use the same external run ID without collisions or disclosure. Per-credential locking serializes revocation and active uploads: an upload already authorized before revocation can complete; subsequent uploads fail. API errors do not echo request bodies, credentials or parser values. Sanitized-schema validation rejects extra run fields or raw scanner report fields, rather than saving them. Human-authored policy metadata and exception reasons are not automatic secret-scanner inputs: do not paste credentials or raw matched values into those fields.

Migration 002 adds tenant/identity/credential/management tables and scoped links to Milestone 2's immutable history tables. It leaves Milestone 1 evidence and Milestone 2 policy/run formats unchanged. API startup applies both migrations idempotently under an advisory lock. Hosted policies are immutable versions. Exception review transitions are locked and final. Original run findings and decisions remain visible even when an exception changes the gate.

## Operations, retention and recovery

`/health/live` checks the process; `/health/ready` queries PostgreSQL. Compose waits for database/API readiness. API logs are JSON event records with generated request ID, method and status, without URLs, headers, bodies, tokens or exception strings. Access logs are disabled in Uvicorn, Nginx and OAuth2 Proxy. A gateway failure can prevent browser access without affecting offline CLI decisions.

Evidence/run history is retained indefinitely by default. This avoids silently removing replay dependencies. Make a tenant-approved retention schedule before production; immutable history triggers mean deletion requires a deliberate administrator maintenance procedure, not an application DELETE endpoint. Keep archived evaluator packages and scanner/rule versions alongside backups. Do not retain native scanner reports or source checkouts in the hosted service. Database dumps contain organization metadata and credential hashes: encrypt backups, restrict access and use an external protected location with a documented expiration schedule.

A normal local backup (private file permissions):

```bash
umask 077
docker compose exec -T db pg_dump -U appsec -d appsec -Fc > /secure/location/appsec.dump
```

Restore into an **empty disposable** database, never over a live deployment:

```bash
docker compose exec -T db createdb -U appsec appsec_restore
docker compose exec -T db pg_restore -U appsec -d appsec_restore --no-owner < /secure/location/appsec.dump
```

After a restored service is configured to use that database, verify the same repository/run detail and decision through authorized API access. The included `bash scripts/backup-restore.sh` automates a disposable restore, compares every stored run body's digest, and retrieves web-blocked via the API against the restored database. Its in-process identity override is test-only and never installed as a runtime endpoint. Run it after the browser demonstration creates web-blocked. It leaves `appsec_restore` for inspection; remove that disposable database before repeating. Back up the external IdP separately; local Keycloak data has its own Compose volume and must preserve subject IDs for memberships to remain valid. `docker compose down` preserves both volumes; `down -v` destroys local data.

## Verification commands and observed results

Initial repository inspection found no backend, frontend or identity conventions. Before changes, the existing suite had 13 tests, ten passing and three skipped.

```bash
.venv/bin/python -m unittest discover -s tests -v
python3 -m compileall -q appsec tests scripts
docker compose config --quiet
bash -n scripts/backup-restore.sh scripts/test-postgres.sh
```

Observed: **18 tests, 14 passed, 4 skipped**. New runnable tests cover payload allowlisting, unchanged existing fixtures/core decisions, anonymous identity, signed-token issuer/client/expiry validation and the role matrix. PostgreSQL-hosted tests are supplied for cross-tenant list/detail/export/write authorization, wrong-repository credentials, identical/conflicting retries, revocation, developer/approver policy permissions and exception approval. They did not run here. Existing OPA/Gitleaks integration tests also remain skipped.

The TypeScript/React source successfully transpiled and bundled with cached esbuild 0.28.2, React and ReactDOM 19.2.8. This is a syntax/bundle check, **not** a TypeScript type-check or browser acceptance run. Normal `npm install` failed with EAI_AGAIN resolving registry.npmjs.org; Python web dependency downloads also failed. Existing cached Python wheels enabled contract tests. A cached Python 3.14 TestClient smoke attempt stalled and was not counted as an HTTP integration pass; the Compose image uses Python 3.12.

`docker info` and `bash scripts/backup-restore.sh` both failed with permission denied for `/var/run/docker.sock`. Consequently the empty-database stack startup, real migration/API ingestion, identity redirect flow, end-to-end browser test and backup/restore acceptance checks are **not verified in this environment**. No remote deployment or external database was touched.

With Docker access and package downloads, run:

```bash
python -m pip install -e '.[web,test-web]'
bash scripts/test-postgres.sh                 # disposable PostgreSQL API + history checks
docker compose up --build -d
docker compose exec -T api python - < scripts/seed-hosted.py
PYTHONPATH=. python scripts/hosted-fixture.py
cd web
npm install
npm run build                                # includes TypeScript checking
npx playwright install chromium
npm run test:e2e                              # empty local DB; registers demo/web
cd ..
bash scripts/backup-restore.sh
```

The browser test signs in through the real local IdP, registers the application, uploads a blocked run, navigates from application list to its evidence, tests developer and approver UI/API permissions and checks an outsider's API denial. Run it once against a fresh disposable stack; it intentionally uses stable demo identities rather than deleting immutable history. For a manual demonstration use the setup and first-upload commands above, then open **http://localhost:4180**.
