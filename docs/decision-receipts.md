# Pinned decision receipts

A version 3 saved run adds `receipt` to the familiar run display fields. Its decision is
recomputed from a sanitized v2 source run, embedded trusted bundle, explicit evaluation time
and exception snapshot. The receipt records policy pin, compiler/legacy evaluator, receipt
algorithm version, target, per-control scope, evidence digests and observation time. No missing
scanner material is reconstructed. v1 CLI and v2 evaluator bytes remain unchanged.

Policy distribution envelope version 2 wraps an existing compiler bundle as `policy_bundle`
and adds `max_age_seconds` by control ID. The pin hashes the entire envelope. Version 1 bundles
remain supported. Age greater than the limit (not equal), or a future observation time, makes
evidence unavailable with an explicit reason. Observation time is the source run's evaluation
instant: this is a trusted collector attestation, not proof of scanner execution time. The CI
credential owner must collect honestly; imported old evidence must not be relabeled as fresh.

Replay checks every derived receipt field and the complete decision. It requires the compatible
archived policy compiler, legacy evaluator and receipt implementation; mismatches fail closed.
`appsec policy evaluate --receipt` opts into the new output, preserving older compact-output callers.
`appsec replay` and history replay dispatch version 3 receipts without changing v2 replay.

## Trust and ingestion

Apply migration 014 and runtime grants. An authorized policy manager registers an exact bundle:

```
PUT /api/v1/repositories/{repository_id}/policy-pin
{"pin":"<sha256>","bundle":{...}}
```

Repository-scoped CI credentials can submit `/api/v1/ci/runs` but cannot register pins. Upload
rejects unregistered repository pins, wrong repository/commit bindings, altered decisions and
unapproved exception snapshots. Identical run IDs/content are idempotent; different valid content
under the same ID returns 409. Historical pin registrations are immutable, and old registered
pins remain uploadable for delayed offline recovery. Selecting a new active pin affects future
scheduled runs, not previous receipts. Pin revocation/retirement is not implemented.

The scheduled worker loads the active repository/environment pin before collection. HSTS settings
are collected using its requirements and the receipt drives findings and verification. Scheduling
still only collects the supported HSTS source; additional controls without evidence stay unknown.
No registered pin retains legacy schedule behavior. Do not claim fleet enforcement until each
applicable schedule has an active pin. Run detail and exports expose the same stored receipt;
summary triggers read its authoritative decision and commit directly.

## CI and offline demonstration

The Actions example loads `.github/appsec-policy.json` and its pin, scanner configuration and
receipt script from the trusted PR base checkout. The candidate is scan data only. It retains the
receipt artifact; it does not upload externally by default. `scripts/integration-ci.sh` uploads
its exact receipt when API credentials are explicitly configured. Its gate status comes from that
same artifact, and tool errors exit 2 before upload.

```bash
export PATH="$PWD/.venv/bin:$PATH"
PYTHONPATH=. python scripts/demo-receipt.py
APPSEC_POLICY_PIN=$(cat runs/receipt-demo/pin.txt) \
APPSEC_POLICY_SOURCE=runs/receipt-demo/bundle.json \
APPSEC_SAVED_RUN=runs/receipt-demo/source.json \
APPSEC_APPLICATION=example APPSEC_ENVIRONMENT=production bash scripts/integration-ci.sh
# Expected exit 1, block: evidence stale: trusted maximum age exceeded
appsec policy replay-receipt --run runs/integration-decision.json \
  --pin "$(cat runs/receipt-demo/pin.txt)" --commit aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
# Expected exit 1 and the same block/reason
```

Checked-in examples/receipts contains the legacy-allow source, bundle, pin and stale-block receipt.
Rebuild fixtures/pins deliberately when upgrading compiler/evaluator artifacts. Never calculate
an expected trusted pin from a candidate-controlled bundle at evaluation time.

## Verification and operator prerequisites

Executed: receipt/advanced-policy tests, 17 passed and 4 PostgreSQL skips; fixture generation;
CI integration script and offline replay both exited 1 with the same stale reason; Ruff,
compileall and TypeScript/Vite build passed. API contract snapshot regenerated. The HTTP test
covers unregistered pin, duplicate upload, conflicting retry, wrong commit and run-detail readback;
it requires disposable PostgreSQL and was skipped here. A browser test checks the same fixture
on the run-detail screen, but browser listener restrictions prevent executing it in this sandbox.

Required: run all migrations and HTTP tests on a disposable database; run the operations browser
suite; run real Gitleaks in the trusted Actions example; test schedule ingestion and verification
with registered pins; verify GitHub required-workflow rules and restricted bypass. No GitHub-side
settings, external providers or hosted services were changed. Local fixture/replay verification
is not full hosted/Actions acceptance.
