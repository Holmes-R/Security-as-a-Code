# Entitlement transaction inventory

Reviewed 30 December 2026. All helpers short-circuit when APPSEC_SAAS_ENABLED is not
`true`; offline evaluators never import this layer. Existing migration 013 supplies the
ledger and immutable plan versions; no schema change is required for this update.

| Entitlement | Authoritative operation | Accounting and retry identity |
| --- | --- | --- |
| applications | hosted.register, also called by enterprise repository registration | Tenant lock before INSERT; application.created checks current application rows; duplicate repository cannot allocate another application |
| evaluations | hosted.upload; posture_store.save; cloud_api.evaluate | evaluation.completed + repository-derived internal run UUID; scheduled UUID also includes environment; cloud evaluations use persisted evaluation UUID |
| users | hosted.membership_update, administration_api.accept, enterprise_identity.synchronize | Current memberships gauge; invitation replay returns original result; existing role changes no longer allocate seats |
| evidence_bytes | hosted.upload, posture_store.save, cloud_api.ingest, compliance_api.submit/renew | saas_storage keys: internal run ID, account/snapshot ID, attachment content digest; serialized tenant quota check before insert |
| ai_requests | ai_api.assist | Preflight before provider; ai.request_completed with durable usage UUID in same transaction |
| reports | analytics_api.create report and due_reports; compliance_api.report | Persisted report UUID; scheduled template/slot uniqueness; on-demand compliance generation has a new UUID per call |
| integrations | enterprise_api.register | Enabled integration rows checked by integration.registered |
| integration_activity | enterprise_api.enqueue | integration.enqueued with persisted delivery UUID; existing event reconciliation prevents a second queued delivery |
| api_requests | hosted.access and hosted.upload | Server-generated HTTP request UUID, once per organization per successful transaction; each retry is a separate API request, but not a second evaluation |
| frameworks | compliance_api.add_framework | Current framework rows checked by compliance.framework_created |
| policy_templates | plugin_api.register | Registered non-deprecated policy_template plugin versions; plugin.registered gauge; same name/version retry reuses existing registration |
| enterprise_identity | enterprise_identity.synchronize | saas.feature before group synchronization |
| retention_days | saas_api settings; compliance_api submit/renew | Plan ceiling on organization setting; retention_until limited relative to collected_at; no automatic deletion |

The customer usage API reads saas_usage directly for counters, domain rows for gauges,
and saas_storage for bytes. Historical period selection affects counters, not current gauges.
The React customer portal renders this API response. Billing/export recovery endpoints are
excluded from API quotas so customers can recover when exhausted or suspended.

Product authorization locks the tenant before writes. Suspension, canceled/past-due subscriptions
and expired trials deny writes, while ordinary reads remain available until closure. Downgrades
do not delete existing records: additional capacity must fit the new limit. Existing role edits
remain possible without consuming a new user seat. Quota exceptions roll back product changes,
usage and audit rows together. Credential verification follows tenant-before-credential lock order
and rechecks revocation while holding the credential lock.

## Limits still requiring work

This inventory is not a claim that every operation has durable request idempotency. New cloud
assessment requests, AI requests and ad-hoc reports allocate new operation IDs; network retries
without an existing operation identity are still separate operations. AI calls hold a database
transaction and can incur provider usage before rollback; durable reservation/reconciliation is
not implemented. Historical evidence predating enrollment is not automatically backfilled into
storage accounting. Attachment upload and database commit are not atomic. Registered template
versions are the current advertised gauge, not number of template uses. These gaps must be
resolved before billing customers on those measurements.

## Acceptance tests

`tests/test_saas_operations.py` includes real FastAPI HTTP routing via TestClient with independent
PostgreSQL connections per request (only identity and database dependencies replaced):

- Upload identical sanitized run twice; assert one evaluation ledger row and dashboard equality.
- Race two HTTP registrations for one remaining slot; require one 201 and one 429.
- Compare dashboard application count, API count and evidence bytes with persisted source rows.
- Reject conflicting upload content without changing counters.

Run `APPSEC_TEST_DATABASE_URL=<disposable PostgreSQL> bash scripts/check-saas.sh` or let the script
create a disposable Docker database. In this environment: 7 boundary tests passed, 6 DB/HTTP tests
skipped, lint passed, and qualification exits 2 because Docker access is denied and no test DSN is
available. No HTTP concurrency or billing correctness claim is established by the skipped tests.
