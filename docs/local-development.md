# Local development

Use Docker with Compose v2, Bash, curl and available localhost ports 4180 and 8080. Run commands from the repository root. First startup downloads images and packages.

## Start the application

```bash
bash scripts/local.sh
```

The script builds the web and API images, enables the posture worker, starts PostgreSQL, Keycloak and the gateway, runs migrations on API startup, seeds local memberships and waits for identity and API readiness. Open http://localhost:4180. Local users are `admin`, `developer`, `approver` and `outsider`. Each local password is `local-` followed by the username. Use Applications to register a repository. See [hosted setup](../MILESTONE3.md) for CI upload and [posture setup](../MILESTONE4.md) for the disposable repository.

Check `docker compose --profile posture ps` and `curl -f http://localhost:4180/health/ready`. Stop the development stack with `docker compose --profile posture down`. Named development volumes persist.

## Prepare the browser demonstration

Use Python 3.11+, Git and Node 22 with npm. Install once.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[web,test-web]'
npm --prefix web ci
web/node_modules/.bin/playwright install chromium --only-shell
```

With demo ports 4181 and 8081 free, run the entire demonstration.

```bash
bash scripts/local.sh demo
```

The demo creates a fresh Compose project, seeds a local Git repository and generates a sanitized run from `examples/m2`. Playwright exercises a blocked upload, exception review and a separate remediation approval, merge and verification. The browser triggers verification explicitly, so the polling worker stays off in demo mode. The exit trap removes only the temporary demo stack and its volumes.

Compose supplies local settings. For other deployments see [example.env](../deploy/example.env) and [the registry format](../deploy/integrations.local.json). The API and worker need the same database and registry. The sample identity realm and Git integration are for disposable local use.

For an older persisted Keycloak realm, add the built-in `basic` scope as a default client scope on `appsec-local` and sign in again. Startup realm import applies to newly created realms.

## Milestone 6 administration and quality checks

After upgrading existing local volumes, API startup applies migration 005. New production deployments must migrate separately. Sign in as local admin, open Administration and assign a role or invite an existing Keycloak subject. The invitee signs in to accept. No email is sent. Select a repository first to manage its service identities; use Audit log to filter actions, and Background jobs to inspect/cancel/retry work.

```bash
export PATH="$PWD/.venv/bin:$PWD/.tools:$PATH"
bash scripts/quality.sh
(cd web && npx playwright test --config playwright.operations.config.ts)
bash scripts/local.sh demo
```

The synthetic operations browser tests use a separate Vite listener on 5178. The full demo now includes backup/restore/readback using a uniquely named disposable restore database. See [milestone-6.md](milestone-6.md) for observed outcomes and environment restrictions.

## Policy workspace

Start the existing stack and open **Policy workspace**. Use developer to author/request review, approver to approve another actor's exact version and admin to publish. Select a repository before simulating saved evidence. Configure/attest evidence sources before using templates.

```bash
bash scripts/demo-policy.sh       # offline synthetic CLI flow
bash scripts/local.sh demo        # fresh hosted approval/browser/restore flow
```

The full demo generates `runs/policy-demo/` and includes `web/tests/policy.spec.ts`. Production deployments must apply migration 006 and reapply runtime grants. Scheduled publication requires the worker. See [milestone-7.md](milestone-7.md) for exact commands and the v3/legacy gate boundary.

## Compliance

Run `.venv/bin/python scripts/demo-compliance.py` for the shared synthetic evidence example. After `bash scripts/local.sh`, open Compliance to register framework references and review evidence. Migration 007 applies during development startup.

## Analytics

Run `.venv/bin/python scripts/benchmark-analytics.py` for the known synthetic dataset. Start the existing stack and open Analytics. Migration 008 and runtime grants are required for hosted reports.

## Enterprise integrations

Use `examples/integrations/registry.mock.json` through APPSEC_ENTERPRISE_REGISTRY in API/worker. Run `.venv/bin/python scripts/demo-integrations.py`; open Integrations in the local dashboard. External delivery is disabled by default.

## Optional AI assistant

Run `.venv/bin/python scripts/demo-ai.py` without credentials or services. For the hosted assistant, start the existing stack, apply migration 010/runtime grants, and enable the mock provider for a synthetic organization with the administrator settings API documented in [milestone-11.md](milestone-11.md). AI is off by default; offline evaluation remains independent.

## Cloud governance

Run the offline fixture demonstration with:
~~~bash
.venv/bin/python scripts/demo-cloud.py
bash scripts/local.sh start
~~~
Open http://localhost:4180 and select Cloud governance. Development applies migration 011; production must migrate and reapply runtime grants. Use sanitized imports or local mock providers. See [milestone-12.md](milestone-12.md) for commands and fixture expiry.

## SDKs, plugins and editor tooling

Run bash scripts/check-developer.sh to verify/build local SDK and VSIX packages, and .venv/bin/python scripts/demo-plugins.py for the offline sample extensions. Start the normal stack and select Developer platform; development applies migration 012. A different approver must review a registered plugin before a manager can enable it. [Developer portal](developer/README.md) includes SDK installation and the localhost-only hosted smoke command.

## SaaS and billing

Enable the commercial layer for the API:

~~~bash
export APPSEC_SAAS_ENABLED=true
export APPSEC_BILLING_PROVIDER=mock
docker compose up --build -d
~~~

Sign in and create an organization from the welcome panel, or open **Customer portal** /
**Platform admin**. Usage metering, plans and invoices use migration 013. Billing is sandbox-only;
never set a live payment key. Run the database-backed gate with
`APPSEC_TEST_DATABASE_URL=... bash scripts/check-saas.sh`, or the synthetic lifecycle with
`.venv/bin/python scripts/demo-saas.py`. See [milestone-14.md](milestone-14.md).


SaaS usage enforcement applies to API and worker processes when APPSEC_SAAS_ENABLED=true. Existing organizations must be provisioned before product use; billing/export recovery remains available. The demo requires APPSEC_TEST_DATABASE_URL and labels remediation verification as a separate required check.

## Running a disposable demo beside development

```bash
bash scripts/local.sh start  # development: 4180 / 8080
APPSEC_WEB_PORT=14180 APPSEC_IDENTITY_PORT=18080 bash scripts/local.sh demo
```

Demo defaults are 4181/8081 if no ports are supplied. Each demo gets a new Compose project and
isolated volumes; its exit trap removes only that project's resources. Generated Keycloak realm
and OAuth settings use the chosen ports, as do readiness checks and Playwright. Development
configuration lives under `.appsec/local-config/`; changing ports on an existing development
realm requires an administrator to update that realm's client redirects (import does not overwrite
an existing realm). Use a fresh demo to avoid touching the development realm. Browser tests use
separate browser contexts. `APPSEC_BROWSER_BASE_URL` overrides the full-stack Playwright URL.
The operations fixture requires `.venv/bin/python`, or APPSEC_TEST_PYTHON, with project dependencies.
