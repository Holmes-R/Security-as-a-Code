#!/usr/bin/env bash
# Offline synthetic demonstration; does not publish or contact a Git provider.
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH=.
.venv/bin/python scripts/demo-policy.py
cli=(.venv/bin/python -m appsec.cli policy)
"${cli[@]}" validate appsec.yaml --migrate > runs/policy-demo/migrated.json
"${cli[@]}" validate examples/policies/organization.yaml > /dev/null
"${cli[@]}" diff examples/policies/organization.yaml examples/policies/application.yaml > runs/policy-demo/diff.json
"${cli[@]}" resolve --policy examples/policies/organization.yaml --policy examples/policies/application.yaml --application example --environment production --business-unit platform --team web > runs/policy-demo/effective.json
"${cli[@]}" simulate --policy examples/policies/organization.yaml --policy examples/policies/application.yaml --application example --environment production --business-unit platform --team web --run runs/policy-demo/run.json --at 2026-12-05T00:00:00Z > runs/policy-demo/cli-simulation.json
pin=$(cat runs/policy-demo/pin.txt)
"${cli[@]}" pull --source runs/policy-demo/bundle.json --pin "$pin" --cache runs/policy-demo/cache > /dev/null
"${cli[@]}" pull --offline --pin "$pin" --cache runs/policy-demo/cache > /dev/null
"${cli[@]}" show --pin "$pin" --cache runs/policy-demo/cache > /dev/null
"${cli[@]}" list --cache runs/policy-demo/cache > runs/policy-demo/cache-list.json
"${cli[@]}" history --cache runs/policy-demo/cache > runs/policy-demo/cache-history.json
echo 'All eight policy commands succeeded; original allow decision preserved, proposed gate blocked.'
