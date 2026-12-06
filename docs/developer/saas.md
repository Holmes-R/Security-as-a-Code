# SaaS APIs and extension points

The SaaS layer is additive. Existing hosted endpoints, evaluator bytes and historical run formats
are unchanged. All routes are under `/api/v1/saas` and require an authenticated subject through the
existing OIDC boundary, except the public capability endpoint and the signature-verified webhook.

## Capability

```http
GET /api/v1/saas/plans
```

Returns `{"enabled": bool, "billing": "test-only", "api_version": 1}`. Safe to call unauthenticated
for the dashboard welcome panel.

## Self-service

| Method | Path | Purpose |
|---|---|---|
| POST | `/saas/signup` | Create organization, admin membership, workspace, trial tenant. Requires `Idempotency-Key`. |
| GET | `/saas/orgs/{org}` | Profile, plan, entitlements, onboarding, closure state. |
| PUT | `/saas/orgs/{org}/settings` | Display name, retention, support contact. |
| POST | `/saas/orgs/{org}/workspaces` | Add a metadata workspace. |
| POST | `/saas/orgs/{org}/subscription` | Change plan/cancel. Requires `Idempotency-Key`. |
| GET | `/saas/orgs/{org}/usage` | Period counters, gauges, near-quota notifications. |
| GET | `/saas/orgs/{org}/usage/history` | Paged usage events. |
| GET | `/saas/orgs/{org}/invoices` | Paged sandbox invoices. |
| GET | `/saas/orgs/{org}/support` | Paged support cases. |
| POST | `/saas/orgs/{org}/support` | Create a support case. |
| POST | `/saas/orgs/{org}/closure` | Request closure (read-only transition). |
| GET | `/saas/orgs/{org}/export` | Paged export by `section`; `format=json` streams a download. |
| GET | `/saas/catalog` | Plan catalog (immutable revisions). |

## Platform administration

Gated by a row in `platform_administrators`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/saas/platform` | Aggregate health, tenant page, jobs, support, incidents, usage. |
| POST | `/saas/platform/tenants/{org}/provision` | Enroll an existing organization. |
| GET | `/saas/platform/tenants/{org}` | Tenant detail. |
| PUT | `/saas/platform/tenants/{org}` | Audited lifecycle change. |
| GET | `/saas/platform/usage` | Aggregate usage by metric and plan. |
| GET | `/saas/platform/jobs` | Durable jobs across repositories. |
| GET | `/saas/platform/incidents` | Operational incidents. |
| POST | `/saas/platform/incidents` | Record an incident. |
| PUT | `/saas/platform/support/{case}` | Update status/response. |
| POST | `/saas/platform/plans` | Publish an immutable plan revision. |

## Billing webhook

```http
POST /api/v1/saas/billing/webhook
X-Billing-Timestamp: <unix seconds>
X-Billing-Signature: sha256=<hex hmac>
```

The signature is HMAC-SHA256 over `<timestamp>.<body>`. Events are content-fingerprinted, deduplicated
by ID and ordered by sequence. See `docs/runbooks/billing-sandbox.md`.

## Data model

Migration `013_saas.sql` adds `saas_plans`, `saas_tenants`, `saas_workspaces`, `saas_usage`,
`saas_usage_commands`, `saas_notifications`, `saas_invoices`, `saas_support_cases`, `saas_incidents`
and `saas_events`. Usage, invoices, events and plan revisions are append-only and protected by the
existing `appsec_immutable()` trigger.

## Python helpers

`appsec/saas.py` exposes entitlement resolution, tenant state, usage accounting and quota checks.
`appsec/saas_api.py` contains the FastAPI router. `appsec/billing.py` defines the provider protocol
and the mock, sandbox-gateway and stripe-test adapters.

## SDKs and generated types

The SaaS routes appear in the generated OpenAPI document. Regenerate types with
`.venv/bin/python scripts/export-api.py`; the Python and TypeScript SDKs under `sdk/` build from the
same schema.
