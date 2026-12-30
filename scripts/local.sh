#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-start}" in
  start)
    services=(--profile posture)
    export APPSEC_WEB_PORT=${APPSEC_WEB_PORT:-4180}
    export APPSEC_IDENTITY_PORT=${APPSEC_IDENTITY_PORT:-8080}
    config_dir="$PWD/.appsec/local-config/$APPSEC_WEB_PORT-$APPSEC_IDENTITY_PORT"
    ;;
  demo)
    # A new project keeps demo repositories and role fixtures separate from development.
    export COMPOSE_PROJECT_NAME="appsec-demo-$(date +%s)-$$"
    services=()
    export APPSEC_WEB_PORT=${APPSEC_WEB_PORT:-4181}
    export APPSEC_IDENTITY_PORT=${APPSEC_IDENTITY_PORT:-8081}
    export COMPOSE_FILE="$PWD/compose.yaml"
    config_dir=$(mktemp -d)
    trap 'docker compose down --volumes || true; rm -rf "$config_dir"' EXIT
    ;;
  *) echo "Usage: bash scripts/local.sh [start|demo]" >&2; exit 2 ;;
esac

python3 scripts/local-config.py "$config_dir" "$APPSEC_WEB_PORT" "$APPSEC_IDENTITY_PORT"
export APPSEC_REALM_FILE="$config_dir/realm.json"
export APPSEC_OAUTH_CONFIG="$config_dir/oauth2-proxy.cfg"
export APPSEC_BROWSER_BASE_URL="http://localhost:$APPSEC_WEB_PORT"

docker compose "${services[@]}" up --build -d --wait --wait-timeout 180
docker compose exec -T api python - < scripts/seed-hosted.py
curl -fsS --retry 60 --retry-all-errors --retry-delay 2 --max-time 5 \
  "http://localhost:$APPSEC_IDENTITY_PORT/realms/appsec/.well-known/openid-configuration" -o /dev/null
curl -fsS --retry 10 --retry-all-errors --retry-delay 1 --max-time 5 \
  "$APPSEC_BROWSER_BASE_URL/health/ready" -o /dev/null
if [[ ${1:-start} == start ]]; then
  echo "Dashboard ready at $APPSEC_BROWSER_BASE_URL"
  exit 0
fi

# Only change ownership of the empty demo directory on this fresh volume.
docker compose exec -T --user root api install -d -o appsec -g appsec /repos/demo
docker compose exec -T api python - < scripts/seed-m4-hosted.py
PYTHONPATH=. .venv/bin/python scripts/hosted-fixture.py
PYTHONPATH=. .venv/bin/python scripts/demo-policy.py
APPSEC_POSTURE_E2E=1 npm --prefix web run test:e2e

bash scripts/backup-restore.sh
