#!/usr/bin/env bash
# Verify backup/restore using two disposable PostgreSQL 16 containers.
# Never touches a real database. Requires Docker.
set -euo pipefail
cd "$(dirname "$0")/.."
src="appsec-bk-src-$RANDOM-$$"
dst="appsec-bk-dst-$RANDOM-$$"
dump=$(mktemp)
cleanup(){ docker rm -f "$src" "$dst" >/dev/null 2>&1 || true; rm -f "$dump"; }
trap cleanup EXIT
start(){ docker run -d --name "$1" -e POSTGRES_PASSWORD=test -e POSTGRES_DB=appsec -p 127.0.0.1::5432 postgres:16-alpine >/dev/null; }
wait_for(){ for _ in $(seq 1 30); do docker exec "$1" pg_isready -U postgres -d appsec >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
start "$src"; start "$dst"
wait_for "$src"; wait_for "$dst"
src_port=$(docker port "$src" 5432/tcp | cut -d: -f2)
dst_port=$(docker port "$dst" 5432/tcp | cut -d: -f2)
export APPSEC_TEST_DATABASE_URL="postgresql://postgres:test@127.0.0.1:$src_port/appsec"
export APPSEC_SAAS_ENABLED=true APPSEC_BILLING_PROVIDER=mock
.venv/bin/python scripts/demo-saas.py >/dev/null
rows=$(.venv/bin/python - <<'PY'
import os
from appsec.history import connect
with connect(os.environ["APPSEC_TEST_DATABASE_URL"]) as c:
    print(c.execute("SELECT count(*) FROM saas_tenants").fetchone()[0])
    print(c.execute("SELECT count(*) FROM saas_usage").fetchone()[0])
    print(c.execute("SELECT max(version) FROM appsec_schema_versions").fetchone()[0])
PY
)
docker exec "$src" pg_dump -U postgres -d appsec -Fc > "$dump"
docker exec -i "$dst" pg_restore -U postgres -d appsec --no-owner --clean --if-exists < "$dump"
export APPSEC_TEST_DATABASE_URL="postgresql://postgres:test@127.0.0.1:$dst_port/appsec"
restored=$(.venv/bin/python - <<'PY'
import os
from appsec.history import connect
from appsec.migrations import verify
with connect(os.environ["APPSEC_TEST_DATABASE_URL"]) as c:
    verify(c)
    print(c.execute("SELECT count(*) FROM saas_tenants").fetchone()[0])
    print(c.execute("SELECT count(*) FROM saas_usage").fetchone()[0])
    print(c.execute("SELECT max(version) FROM appsec_schema_versions").fetchone()[0])
PY
)
if [[ "$rows" != "$restored" ]]; then
  echo "backup verification failed: before=[$rows] after=[$restored]" >&2
  exit 1
fi
echo "backup/restore verified: tenants/usage/schema identical ($rows)"
