#!/usr/bin/env bash
set -euo pipefail
python scripts/demo-m2.py
mkdir -p runs/m2
for name in a b; do
  appsec effective-policy --baseline examples/m2/baseline.json --policy "examples/m2/repo-$name.json"
  appsec decide --baseline examples/m2/baseline.json --policy "examples/m2/repo-$name.json" \
    --repository-id "example/$name" --commit aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
    --evidence "examples/m2/evidence-$name.json" --exceptions examples/m2/approvals.json \
    --at 2026-12-04T00:00:00Z --run-id "demo-$name" --out "runs/m2/$name.json"
  appsec replay --run "runs/m2/$name.json"
done
