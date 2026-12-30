#!/usr/bin/env bash
# SaaS-focused quality gate. Uses a disposable PostgreSQL when Docker is available.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$PWD/.venv/bin:$PATH"
ruff check appsec tests scripts
python -m compileall -q appsec tests scripts
if [[ -z "${APPSEC_TEST_DATABASE_URL:-}" ]]; then
  if ! docker info >/dev/null 2>&1; then
    echo "Incomplete qualification: provide a disposable APPSEC_TEST_DATABASE_URL or accessible Docker" >&2
    exit 2
  fi
  container="appsec-saas-$RANDOM-$$"
  cleanup(){ docker rm -f "$container" >/dev/null 2>&1 || true; }
  trap cleanup EXIT
  docker run -d --name "$container" -e POSTGRES_PASSWORD=test -e POSTGRES_DB=appsec -p 127.0.0.1::5432 postgres:16-alpine >/dev/null
  port=$(docker port "$container" 5432/tcp | cut -d: -f2)
  export APPSEC_TEST_DATABASE_URL="postgresql://postgres:test@127.0.0.1:$port/appsec"
fi
python scripts/wait-test-database.py
bash scripts/verify-migrations.sh
python -m unittest tests.test_saas tests.test_saas_operations -v
npm --prefix web run build
python scripts/demo-saas.py
python scripts/release.py check
python scripts/release.py sbom
