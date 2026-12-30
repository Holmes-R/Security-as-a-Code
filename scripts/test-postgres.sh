#!/usr/bin/env bash
set -euo pipefail
container="appsec-test-$RANDOM-$$"
trap 'docker rm -f "$container" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$container" -e POSTGRES_PASSWORD=test -e POSTGRES_DB=appsec -p 127.0.0.1::5432 postgres:16-alpine
port=$(docker port "$container" 5432/tcp | cut -d: -f2)
export APPSEC_TEST_DATABASE_URL="postgresql://postgres:test@127.0.0.1:$port/appsec"
python scripts/wait-test-database.py
APPSEC_ENV=testing OIDC_ISSUER=http://identity.test/realm OIDC_JWKS_URL=http://identity.test/certs OIDC_CLIENT_ID=testing APPSEC_TEST_DATABASE_URL="postgresql://postgres:test@127.0.0.1:$port/appsec" python -m unittest discover -s tests -p 'test_*.py' -v
