#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
.venv/bin/ruff check appsec tests scripts sdk/python examples/sdk
.venv/bin/python scripts/export-api.py
.venv/bin/python -m unittest discover -s tests -q
.venv/bin/python -m compileall -q appsec sdk/python/appsec_sdk scripts tests
web/node_modules/.bin/tsc -p sdk/typescript/tsconfig.json
node --test --test-isolation=none --test-reporter=spec sdk/typescript/tests/*.mjs vscode/extension.test.cjs
npm --prefix web run build
.venv/bin/python scripts/demo-plugins.py
mkdir -p dist/packages
.venv/bin/python -c "import shutil; shutil.rmtree('sdk/python/build', ignore_errors=True)"
.venv/bin/python -m pip wheel --no-deps --no-build-isolation ./sdk/python -w dist/packages
npm pack ./sdk/typescript --pack-destination ./dist/packages --ignore-scripts --cache /tmp/appsec-npm-cache
.venv/bin/python scripts/package-developer.py
