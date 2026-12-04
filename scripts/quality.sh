#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
.venv/bin/ruff check appsec tests scripts
.venv/bin/python -m compileall -q appsec tests scripts
.venv/bin/python -m unittest discover -s tests -v
opa test appsec/policy.rego tests/policy_test.rego
npm --prefix web run build
# Exact evaluator bytes must remain compatible; review changes before accepting a new bundle.
