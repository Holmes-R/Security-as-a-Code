#!/usr/bin/env bash
# Invoked from a trusted evaluator checkout; candidate code must not configure these inputs.
set -euo pipefail
: "${APPSEC_POLICY_PIN:?trusted pin required}" "${APPSEC_POLICY_SOURCE:?trusted bundle source required}"
: "${APPSEC_SAVED_RUN:?sanitized saved run required}" "${APPSEC_APPLICATION:?}" "${APPSEC_ENVIRONMENT:?}"
appsec policy pull --source "$APPSEC_POLICY_SOURCE" --pin "$APPSEC_POLICY_PIN" --cache runs/policy-cache
status=0
appsec policy evaluate --bundle "runs/policy-cache/$APPSEC_POLICY_PIN.json" --pin "$APPSEC_POLICY_PIN" \
  --receipt --run "$APPSEC_SAVED_RUN" --application "$APPSEC_APPLICATION" --environment "$APPSEC_ENVIRONMENT" \
  --at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > runs/integration-decision.json || status=$?
# Upload the exact decision artifact used for this gate.
if [[ "$status" -gt 1 ]]; then exit "$status"; fi
if [[ -n ${APPSEC_API_URL:-} ]]; then
  uploaded=false
  for attempt in 1 2 3 4 5; do
    if python scripts/upload-run.py runs/integration-decision.json; then uploaded=true; break; fi
    sleep "$((attempt * 2))"
  done
  if [[ "$uploaded" != true ]]; then exit 2; fi
fi
exit "$status"
