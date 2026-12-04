#!/usr/bin/env bash
# Disposable local Compose database only. Keeps the source database unchanged.
set -euo pipefail
backup_dir=$(mktemp -d)
restore_db="appsec_restore_${RANDOM}_$$"
cleanup() {
  docker compose exec -T db dropdb -U appsec --if-exists "$restore_db" >/dev/null 2>&1 || true
  rm -rf "$backup_dir"
}
trap cleanup EXIT
umask 077
docker compose exec -T db pg_dump -U appsec -d appsec -Fc > "$backup_dir/appsec.dump"
docker compose exec -T db createdb -U appsec "$restore_db"
docker compose exec -T db pg_restore -U appsec -d "$restore_db" --no-owner < "$backup_dir/appsec.dump"
docker compose exec -T db psql -U appsec -d appsec -Atc "SELECT md5(body::text) FROM appsec_runs ORDER BY id" > "$backup_dir/before"
docker compose exec -T db psql -U appsec -d "$restore_db" -Atc "SELECT md5(body::text) FROM appsec_runs ORDER BY id" > "$backup_dir/after"
diff "$backup_dir/before" "$backup_dir/after"
docker compose run --rm -T -e "APPSEC_DATABASE_URL=postgresql://appsec:local-database-only@db/$restore_db" api python -c '
from fastapi.testclient import TestClient
from appsec.hosted import app, subject
app.dependency_overrides[subject]=lambda:"10000000-0000-0000-0000-000000000001"
with TestClient(app) as c:
    org="20000000-0000-0000-0000-000000000001"
    apps=c.get(f"/api/v1/orgs/{org}/applications").json()
    repo=next(a["repository_id"] for a in apps if a["repository"]=="demo/web")
    r=c.get(f"/api/v1/repositories/{repo}/runs/web-blocked")
    assert r.status_code==200, r.text
    assert r.json()["decision"]["gate"]=="block"
    print("Restored run retrieved through API: web-blocked, gate=block")
'
