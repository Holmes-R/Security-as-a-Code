#!/usr/bin/env bash
# SaaS-focused quality gate. Uses a disposable PostgreSQL when Docker is available.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$PWD/.venv/bin:$PATH"
ruff check appsec tests scripts
python -m compileall -q appsec tests scripts
python -m unittest tests.test_saas -v
npm --prefix web run build
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  container="appsec-saas-$RANDOM-$$"
  cleanup(){ docker rm -f "$container" >/dev/null 2>&1 || true; }
  trap cleanup EXIT
  docker run -d --name "$container" -e POSTGRES_PASSWORD=test -e POSTGRES_DB=appsec -p 127.0.0.1::5432 postgres:16-alpine >/dev/null
  for _ in $(seq 1 30); do
    docker exec "$container" pg_isready -U postgres -d appsec >/dev/null 2>&1 && break
    sleep 1
  done
  port=$(docker port "$container" 5432/tcp | cut -d: -f2)
  export APPSEC_TEST_DATABASE_URL="postgresql://postgres:test@127.0.0.1:$port/appsec"
  bash scripts/verify-migrations.sh
  python -m unittest tests.test_saas -v
  python scripts/demo-saas.py
  python scripts/release.py check
  python scripts/release.py sbom
else
  echo "Docker unavailable: database-backed SaaS checks skipped" >&2
fi
