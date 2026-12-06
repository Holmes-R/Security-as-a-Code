#!/usr/bin/env bash
# Apply and verify all migrations against a disposable PostgreSQL. Never touches production.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -z "${APPSEC_TEST_DATABASE_URL:-}" ]]; then
  echo "APPSEC_TEST_DATABASE_URL is required" >&2
  exit 2
fi
APPSEC_ENV=testing .venv/bin/python - <<'PY'
import os
from appsec.history import connect
from appsec.migrations import upgrade, verify

with connect(os.environ["APPSEC_TEST_DATABASE_URL"]) as conn:
    upgrade(conn)
    upgrade(conn)
    verify(conn)
    versions = [r[0] for r in conn.execute("SELECT version FROM appsec_schema_versions ORDER BY version")]
    tenants = conn.execute("SELECT count(*) FROM saas_tenants").fetchone()[0]
    plans = conn.execute("SELECT count(*) FROM saas_plans").fetchone()[0]
    print(f"migrations: {versions[0]}..{versions[-1]} ({len(versions)} applied), plans={plans}, tenants={tenants}")
PY
