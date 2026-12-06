# Runbook — upgrade and rollback

Applies to hosted SaaS and self-hosted enterprise installations. Migrations are forward-only and
checksummed. A rollback restores the previous image/config and, when a schema change is crossed,
the database snapshot taken before the upgrade.

## Preconditions

- A verified backup exists: `bash scripts/verify-backup.sh` (disposable) or the operator backup job.
- The target image digest is recorded (`docker inspect` / registry digest), not a floating tag.
- The previous release is still deployable.
- Maintenance communication is prepared. No external message is sent by automation.

## Upgrade

1. Record the current state:
   ```bash
   .venv/bin/python scripts/release.py version
   kubectl -n appsec get deploy -o wide
   ```
2. Take a database snapshot (managed instance snapshot or `pg_dump -Fc`).
3. Apply migrations in a single job/pod:
   ```bash
   kubectl -n appsec delete job appsec-migrate --ignore-not-found
   kubectl -n appsec apply -f deploy/kubernetes/40-migration-job.yaml
   kubectl -n appsec wait --for=condition=complete job/appsec-migrate --timeout=10m
   ```
   With Helm the migration runs as a `pre-install,pre-upgrade` hook automatically.
4. Verify the schema:
   ```bash
   kubectl -n appsec exec deploy/appsec-api -- python -m appsec.manage verify
   ```
5. Roll out the new images with a rolling update (`maxUnavailable: 0`).
6. Confirm readiness and run a synthetic smoke check against a non-production tenant:
   ```bash
   curl -fsS https://appsec.example.com/health/ready
   ```

## Rollback

1. Stop new write traffic (scale the worker to zero) if data corruption is suspected.
2. `helm rollback <release> <revision>` or re-apply the previous image digest.
3. If the upgrade crossed a schema change, restore the pre-upgrade database snapshot **before**
   starting the previous image. Migrations do not auto-downgrade.
4. Verify with `python -m appsec.manage verify`, then restore worker traffic.
5. Record the incident using the platform portal incident form; no external message is sent.

## Notes

- `APPSEC_AUTO_MIGRATE` must be `false` in staging and production. Only the migration job applies
  schema changes.
- The chart's migration job is checksum-verified and deleted on success; re-running a release
  recreates it.
