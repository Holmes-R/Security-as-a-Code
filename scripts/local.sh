#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-start}" in
  start) services=(--profile posture) ;;
  demo)
    # A new project keeps demo repositories and role fixtures separate from development.
    export COMPOSE_PROJECT_NAME="appsec-demo-$(date +%s)-$$"
    services=()
    trap 'docker compose down --volumes' EXIT
    ;;
  *) echo "Usage: bash scripts/local.sh [start|demo]" >&2; exit 2 ;;
esac

docker compose "${services[@]}" up --build -d --wait --wait-timeout 180
docker compose exec -T api python - < scripts/seed-hosted.py
curl -fsS --retry 60 --retry-all-errors --retry-delay 2 --max-time 5 \
  http://localhost:8080/realms/appsec/.well-known/openid-configuration -o /dev/null
curl -fsS --retry 10 --retry-all-errors --retry-delay 1 --max-time 5 \
  http://localhost:4180/health/ready -o /dev/null
if [[ ${1:-start} == start ]]; then
  echo 'Dashboard ready at http://localhost:4180'
  exit 0
fi

# Only change ownership of the empty demo directory on this fresh volume.
docker compose exec -T --user root api install -d -o appsec -g appsec /repos/demo
docker compose exec -T api python - < scripts/seed-m4-hosted.py
PYTHONPATH=. .venv/bin/python scripts/hosted-fixture.py
PYTHONPATH=. .venv/bin/python scripts/demo-policy.py
APPSEC_POSTURE_E2E=1 npm --prefix web run test:e2e

bash scripts/backup-restore.sh
