# Production deployment runbook (Milestone 6)

This is a deployment contract, not a statement that the production stack has passed integration/load testing. Read [production-readiness.md](production-readiness.md) for the exact verified scope and release blockers.

## Prerequisites

- Linux containers, Docker Compose v2 (or an orchestrator translating the same constraints), a TLS ingress, PostgreSQL 16+, externally managed Keycloak/OIDC, outbound HTTPS to that provider and any enabled GitHub integrations.
- The PostgreSQL DSNs must be URI encoded, use `sslmode=verify-full`, and reference a trusted CA. Provide a migration-owner DSN and a separate runtime-role DSN. Do not pass passwords as command-line arguments.
- Configure the OIDC confidential client/redirect URI as in [Milestone 3](../MILESTONE3.md), using HTTPS and a non-development client ID. Backend validation intentionally targets Keycloak-style RS256 access tokens with issuer/expiry/subject and `azp` validation. Configure other IdPs explicitly before deployment.
- Use real subjects; never load `deploy/realm.json`, development accounts, demo seed scripts or local Git integrations into staging/production.
- Provision external secret files with ownership/ACLs allowing the image UID to read them (API/worker UID 10001). Host bind-file permissions are not automatically changed by Compose secrets. Keep files outside the checkout. Grant access only to the relevant service.

## Build and promote immutable images

Run the [release-check script](../scripts/release-check.sh) on an isolated CI host with network/Docker access. It runs the complete disposable database and browser regressions and production builds; it fails if scanner binaries are absent. The image build uses exact transitive Python versions, pinned build-tool versions and `npm ci` with the existing integrity-bearing package lock. The Python lock is version based, not hash based; generate and inspect an approved wheelhouse/SBOM in your release pipeline. Scan dependencies and images for vulnerabilities before promotion. These scans were not performed here.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements/testing.lock -r requirements/build.lock
.venv/bin/python -m pip install --no-deps --no-build-isolation -e .
bash scripts/install-tools.sh
bash scripts/release-check.sh

docker build -f deploy/api.production.Dockerfile -t YOUR_REGISTRY/appsec-api:RELEASE .
docker build -f deploy/web.production.Dockerfile -t YOUR_REGISTRY/appsec-web:RELEASE .
```

Push/promote through your normal authorized release process and obtain image digests. Builds allow `PYTHON_IMAGE`, `NODE_IMAGE` and `NGINX_IMAGE` build arguments: set these to your approved base-image digests for reproducible release artifacts. The default tags support local builds; they are not immutable OS/base locks. The production launcher requires deployed API/web/gateway references to contain SHA-256 digests. No registry publication or deployment is performed by the project scripts.

## External configuration and secrets

Copy `deploy/environments/production.env.example` to a protected location such as `/etc/appsec/production.env`; replace **every** placeholder. Staging uses the same contract with `APPSEC_ENV=staging` and separate resources.

Provision these external files:

| File | Required content |
| --- | --- |
| APPSEC_RUNTIME_DATABASE_FILE | PostgreSQL URI for the runtime role, TLS verify-full |
| APPSEC_MIGRATION_DATABASE_FILE | PostgreSQL URI for schema owner, TLS verify-full |
| APPSEC_INTEGRATIONS_FILE | Operator-owned registry mapping names to exact GitHub repositories/branches and secret references; `{}` disables integrations |
| APPSEC_SECRET_DIRECTORY | Projected integration secret files, e.g. a file named APPSEC_GITHUB_TOKEN for registry `token_env: APPSEC_GITHUB_TOKEN` |
| APPSEC_GATEWAY_CONFIG | Production OAuth2 Proxy OIDC configuration, including client/cookie secrets; do not reuse the local config |

The `SecretProvider` protocol has environment and projected-directory adapters. Docker/Kubernetes secrets, Vault Agent or cloud secret-store CSI drivers can populate the directory; no direct cloud SDK or cloud credentials are bundled. Explicit `NAME_FILE` and `NAME_REF` are supported. Directory references cannot traverse outside the mount; projected symlinks within the mount are allowed. Git token values can rotate in place; database/identity/process settings require a restart and full validation. Credential issuance through the API is separate: service tokens are repository-bound, returned once and stored only as digests.

The production gateway config must use:

- `upstreams = ["http://web:8080/"]`, HTTPS issuer/login/redeem/JWKS URLs and the exact public `/oauth2/callback` redirect.
- Fresh client/cookie secrets, `cookie_secure = true`, `cookie_samesite = "lax"`, nonce verification, PKCE S256, and `reverse_proxy = true` behind a trusted TLS ingress.
- `pass_access_token = true`, `pass_basic_auth = false`, `pass_authorization_header = false`, request/auth logs disabled.
- Only the existing exact health, CI upload, and HMAC-authenticated GitHub-event routes in `skip_auth_routes`; all other paths require sign-in. See the local config for these method/path expressions, not for production credentials or endpoints.

Only the gateway binds a loopback host port (4180); API, worker, web and database access stay private. Configure your ingress to terminate HTTPS and forward to that gateway, sanitize forwarding headers and limit request sizes. Match PUBLIC_URL exactly to the browser origin. Make any private CA available to Python/libpq and the proxy. The production deployment intentionally does not bundle a development database or IdP.

## Exact startup order

Load the protected environment without printing its values. Example Bash commands:

```bash
set -a
source /etc/appsec/production.env
set +a

# Uses only the migration DSN, with schema-owner privileges.
bash scripts/production.sh migrate
```

Provision the `appsec_runtime` LOGIN and its password through your database/secret management system. Apply `deploy/runtime-grants.sql` as schema owner using a protected PostgreSQL service definition, not a password-bearing CLI argument:

```bash
PGSERVICEFILE=/etc/appsec/pg_service.conf PGSERVICE=appsec_migration \
  psql -v ON_ERROR_STOP=1 -f deploy/runtime-grants.sql
```

The grant template assumes the role is named `appsec_runtime`; adapt that name if your provisioned role differs. It denies schema creation, TRUNCATE, migration-checksum writes, platform grants and immutable history/audit updates/deletes. API authorization enforces tenants; database row-level security is not implemented.

Bootstrap a platform administrator with the exact OIDC `sub`, using the owner-backed one-off service:

```bash
docker compose -f compose.production.yaml --profile migration run --rm migrate \
  python -m appsec.manage grant-platform --subject YOUR_OIDC_SUBJECT

bash scripts/production.sh start
```

The API validates typed settings, rejects development endpoints/local integrations, validates the migrated schema, opens the bounded pool and audits the configuration fingerprint. Runtime startup never migrates in production. Create an organization, then assign an `organization_admin` through `/api/v1/orgs/{org}/memberships`. Platform creation/grants are deliberately not available to organization members. `revoke-platform` uses the same privileged operator path and records an audit event.

The public application URL is your configured **PUBLIC_URL**. `http://localhost:4180` remains a loopback backend for ingress and the development URL; it is not the production browser origin.

Shutdown:

```bash
bash scripts/production.sh stop
```

API requests have a 30-second graceful drain within a 40-second container grace. Workers stop claiming jobs and terminate the current isolated child; unfinished work retries with its persisted lease. Never force-stop PostgreSQL during migration or backup. Before migration, take a backup and test restore; migration 004 takes table/index locks and backfills summaries, so test its duration on staging and schedule a maintenance window. There is no automatic downgrade. Roll back the application only to a schema-compatible image; otherwise restore a verified backup.

## Operations

Defaults and their typed environment variables are defined in `appsec/config.py`. Selected settings:

| Setting | Default | Behavior |
| --- | --- | --- |
| APPSEC_ENV | development | development/testing/staging/production only |
| APPSEC_AUTO_MIGRATE | true dev/test, false stage/prod | stage/prod refuses automatic migration |
| APPSEC_POOL_SIZE / POOL_TIMEOUT | 8 / 5 seconds | per API process; exhaustion returns 503 |
| APPSEC_STATEMENT_TIMEOUT_MS | 30000 | API pooled SQL timeout; 5-second lock timeout |
| APPSEC_JOB_TIMEOUT / JOB_ATTEMPTS | 180 seconds / 5 | killable isolated child; bounded attempts |
| APPSEC_RETRY_BASE / RETRY_CAP | 5 / 900 seconds | exponential job backoff |
| APPSEC_HEARTBEAT_SECONDS / WORKER_STALE_SECONDS | 5 / 30 seconds | per-worker health and alerts |
| APPSEC_JOB_RETENTION_DAYS / DELIVERY_RETENTION_DAYS | 30 / 30 | terminal-success/cancel and webhook ledger cleanup |

Two API processes with eight pooled connections each can use 16 connections. Each worker additionally uses a dispatcher connection and an evaluation child connection. Reserve PostgreSQL capacity for migrations, monitoring and backups; API/worker resource limits are explicit in `compose.production.yaml`. Worker concurrency scales by replicas with row-lock claiming. Do not assume the local CPU benchmark determines replica count.

- `/health/live` does not depend on PostgreSQL. `/health/ready` checks the database. Worker health checks its own persisted heartbeat, not another worker's.
- `/api/v1/operations/workers` and `/api/v1/operations/metrics` require platform administration. Metrics use bounded route/status/component labels; no repository names, source, tokens or request bodies. API-process counters reset on restart and must be collected per process/replica. PostgreSQL counters expose evaluation durations and job attempts/outcomes across processes.
- JSON logs include a generated request/correlation ID; responses include X-Request-ID and X-Trace-ID. Valid W3C trace IDs are propagated to GitHub requests; jobs use their durable ID across the subprocess boundary. Optional APPSEC_ERROR_ENDPOINT and APPSEC_TRACE_ENDPOINT receive allowlisted JSON events/spans over HTTPS. They are collector/bridge interfaces, not a native Sentry or OTLP client. No stack locals, arbitrary error messages, headers or evidence are transmitted. Observability failures cannot change an evaluation outcome.
- Alert on readiness failure, pool exhaustion/503s, stale workers, oldest queued-job age, dead letters, error rate, disk/DB growth and backup freshness. Scrape the authenticated metrics route via an IdP-authenticated platform monitoring identity or an ingress/collector bridge; never bypass API authorization to expose it publicly.

Jobs are at-least-once. Leases are fenced before transaction commit. A partial unique index prevents overlapping queued/running/retry/dead jobs for the same repository/environment. Dead jobs block new work for that schedule until explicitly retried; they are not silently discarded. Repository manage permission is required for `/repositories/{repo}/jobs`, `/{job}/cancel`, and `/{job}/retry`. Cancellation cannot undo a committed evaluation or an earlier Git provider action. A final commit fence makes a late cancellation either roll the transaction back or be rejected as already succeeded. Existing native-collector retries remain separate from job retries, retaining UNKNOWN/evidence-loss behavior.

## Backup, restore and retention

Use provider-native encrypted backups plus PostgreSQL PITR/WAL archiving where available. Set and test your own RPO/RTO; none has been measured here. Preserve evaluator/scanner/rule artifacts and the external IdP subject mapping along with database backups. Secret values belong in the secret manager, not backup logs.

```bash
umask 077
PGSERVICEFILE=/etc/appsec/pg_service.conf PGSERVICE=appsec_backup \
  pg_dump --format=custom --file=/secure/backups/appsec.dump

# Restore only into a new disposable or recovery database provisioned by your DBA.
PGSERVICEFILE=/etc/appsec/recovery_service.conf PGSERVICE=appsec_restore \
  pg_restore --exit-on-error --no-owner --no-acl --dbname=appsec_restore /secure/backups/appsec.dump
```

After restore: provision the recovery runtime role; apply/check migrations with `python -m appsec.manage verify` against the restored DSN; grant the runtime role; retrieve the same authorized run/export and compare its decision/evidence reference; replay it with its archived evaluator; test an auditor denial and an authorized read. The existing local `scripts/backup-restore.sh` automates a disposable Compose restore/readback, but could not be rerun in this environment. Restore IdP data separately without changing subjects. Keep owner credentials off runtime hosts after bootstrapping.

Immutable policies, run evidence, results, approvals/timelines and business audit events are retained indefinitely by default. No API deletion can silently break replay. A regulator/tenant-specific deletion workflow, archive store and legal-hold implementation remain outside this milestone. Operational cleanup via `python -m appsec.manage prune` removes successful/cancelled jobs and webhook deliveries after their configured retention, and worker heartbeats after seven days; dead letters remain until resolution. The worker also runs this cleanup. After the webhook deduplication window, provider reconciliation and verified-plan idempotence remain the side-effect safeguards. Schedule rows keep the last two observations, 200 timeline entries, 5,000 event hashes and 1,000 verification event IDs per plan; full observations/timelines remain in immutable tables. Closed finding/plan metadata still grows with actual remediation episodes and requires monitoring.

## Administration and monitoring follow-up (migration 005)

Run owner migrations before the new API/worker version, then reapply runtime grants: invitation and application restriction tables need INSERT/UPDATE. No previous migration is edited. Back up before upgrading; verify on a disposable restored database first. Runtime audit UPDATE/DELETE remains prohibited.

`APPSEC_OTLP_ENDPOINT=https://your-internal-collector/v1/traces` enables OTLP/HTTP JSON spans. It is distinct from the existing `APPSEC_TRACE_ENDPOINT` JSON bridge and is HTTPS-validated in staging/production. Configure it in API and worker environments. Import `deploy/monitoring/grafana.json` and select your Prometheus datasource. The example collector accepts OTLP HTTP on 4318; production must provide a protected HTTPS ingress and approved backend exporter. Metrics at `/api/v1/operations/metrics` still require authenticated platform identity; provision a protected authenticated scrape proxy/token renewal mechanism, never expose this endpoint publicly. Per-process API counters need per-process scraping/aggregation. Direct span export uses bounded synchronous I/O; load-test collector outage latency.

Invitations target already provisioned Keycloak subjects. No email delivery, identity creation or SCIM is performed. Administrators must deliver sign-in instructions separately. Apply application restrictions only after reviewing organization-wide audit/policy visibility. The latest staging acceptance requirements are in `milestone-6.md`.
