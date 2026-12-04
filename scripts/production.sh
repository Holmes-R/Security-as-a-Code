#!/usr/bin/env bash
set -euo pipefail
# Export the settings from a protected environment file before invoking; never use set -x.
for key in APPSEC_API_IMAGE APPSEC_WEB_IMAGE APPSEC_GATEWAY_IMAGE; do
  value="${!key:-}"
  if [[ ! "$value" =~ @sha256:[a-f0-9]{64}$ ]]; then
    echo "$key must reference a release digest" >&2
    exit 2
  fi
done
case "${1:-start}" in
  migrate) docker compose -f compose.production.yaml --profile migration run --rm migrate ;;
  start) docker compose -f compose.production.yaml up -d --wait --wait-timeout 120 api worker web gateway ;;
  stop) docker compose -f compose.production.yaml stop -t 40 ;;
  *) echo 'Usage: scripts/production.sh [migrate|start|stop]' >&2; exit 2 ;;
esac
