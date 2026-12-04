#!/usr/bin/env bash
# Run only on a disposable CI host with Docker and download access.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$PWD/.venv/bin:$PWD/.tools:$PATH"
command -v opa
command -v gitleaks
ruff check appsec tests scripts
python -m pip check
python -m compileall -q appsec tests scripts
bash scripts/test-postgres.sh
opa test appsec/policy.rego tests/policy_test.rego
npm --prefix web ci
npm --prefix web run build
(cd web && npx playwright test --config playwright.operations.config.ts)
bash scripts/local.sh demo
docker build -f deploy/api.production.Dockerfile -t appsec-api:release-check .
docker build -f deploy/web.production.Dockerfile -t appsec-web:release-check .
# Images must run non-root; publish only after your registry vulnerability/SBOM checks pass.
for image in appsec-api:release-check appsec-web:release-check; do
  user=$(docker image inspect --format '{{.Config.User}}' "$image")
  if [[ -z "$user" || "$user" == 0 || "$user" == root ]]; then echo 'Release image must specify a non-root user' >&2;exit 1;fi
done
