#!/usr/bin/env bash
# Run from the repository root after installing the package and real tools.
set -euo pipefail
command -v opa
command -v gitleaks
python -m unittest discover -s tests -v
opa test appsec/policy.rego tests/policy_test.rego -v
appsec validate
sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
for item in clean finding interrupted wrong-commit; do
  expected=1
  if [ "$item" = clean ]; then expected=0; fi
  code=0
  appsec evaluate --repository-id example/repository --commit "$sha" \
    --evidence "fixtures/$item.json" --format json || code=$?
  test "$code" = "$expected"
done
