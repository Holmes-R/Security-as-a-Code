# Milestone 2

The Milestone 1 commands and version 1 evidence remain supported unchanged. The additive commands `catalog`, `effective-policy`, `decide`, `replay`, `collect-semgrep`, `import-semgrep`, `collect-django`, `migrate`, `ingest`, and `history-replay` emit JSON. Exit codes remain 0 for allow/success, 1 for a mandatory block, 2 for input/tool errors. Version 2 multi-control decisions use the deterministic Python evaluator in `milestone2.py`; Milestone 1 still uses its original OPA rule. Adapters never compare policy thresholds.

## Contracts and inheritance

`appsec catalog` prints stable IDs, parameter schemas, accepted evidence types, scope and explanations. Baseline and repository policy use the version 2 structure in `examples/m2/*.json` (JSON or YAML). Unknown controls/parameters/types/versions are rejected. Repository controls may be omitted to inherit the baseline. An explicit override must supply the full control object.

| Parameter | Merge rule |
| --- | --- |
| mandatory | Cannot change true to false; false may become true |
| scope | Must remain committed-tree |
| Semgrep threshold | info < warning < error; a lower threshold strengthens the requirement |
| Django min_seconds | May increase, never decrease |
| Django settings_path | Cannot change an inherited path |
| Gitleaks parameters | Empty; no override |

Weakening is an error with the control path, rather than a silently ignored override. This applies even to optional baseline thresholds. A new repository control may be added. `effective-policy` shows each final parameter's baseline/repository provenance. Inherited equal values retain baseline provenance.

## Observations

Gitleaks evidence stays version 1, including existing fixtures. The version 2 evidence envelope includes `type`, repository, full commit, committed-tree scope, scanner/ruleset versions, completion status and allowlisted `data`.

Semgrep maps native INFO → info, WARNING → warning, ERROR → error. A finding at or above the policy threshold fails. Unknown scanner severities, any native errors, skipped paths, nonzero exit, timeout or malformed output make the scan incomplete and the decision unknown, even if there are no findings. Matching findings' severities remain visible; raw messages, matched values and source lines are discarded. `collect-semgrep` materializes committed regular blobs and runs the installed trusted Semgrep executable with an explicit local rule file, no metrics and no candidate code execution. Rules must be self-contained trusted local rules, not remote registry references. Record and retain the installed Semgrep distribution with the run environment. `import-semgrep` is for a trusted external collector; it cannot authenticate a native report's claimed commit or completion. Never import attacker-supplied reports as trusted CI evidence.

Django's static adapter reads committed source without importing it. Supported modules contain only docstrings and simple/annotated assignments whose values are Python literals; repeated literal assignments use the last value. SECURE_HSTS_SECONDS must resolve to a nonnegative integer literal. Imports, environment lookups, arithmetic, calls, branches, wildcard imports, attribute writes and other dynamic constructs yield incomplete evidence and UNKNOWN. This intentionally conservative subset can reject real settings modules. A pass describes only the inspected setting; checking a deployed HTTP Strict-Transport-Security response header would be a separate control.

Example collection:

```bash
appsec collect-semgrep --repo /path/repo --repository-id owner/repo --commit "$sha" --config /trusted/semgrep.yaml --out semgrep.json
appsec collect-django --repo /path/repo --repository-id owner/repo --commit "$sha" --settings-path settings.py --out django.json
```

Use the evidence mapping format in `examples/m2/evidence-a.json` to combine these observations with Milestone 1's `audit --out` evidence under their control IDs. No arbitrary native report fields are exported by these adapters.

## Approvals and reproducible time

Approval snapshot version 1 has an `exceptions` list. Every exception requires ID, exact repository, control, committed-tree scope, owner, approver, reason and timezone-aware expiry. IDs must be unique. The gate caller must supply `--exceptions /trusted/approvals.json` from a separately controlled organization repository or read-only configuration store outside the candidate checkout, just as it supplies the trusted baseline and evaluator. Candidate policy cannot supply approvals. The CLI is not an approval authority; names in an untrusted file do not constitute authenticated approval. CI must fix these paths in its trusted base workflow; do not expose them as candidate-controlled inputs.

`--at` is required and timezone-aware. An exception is active iff evaluation_time **<** expires_at; it is expired at exact equality. Matching is exact for repository/control/scope. An active exception may allow a mandatory FAIL or UNKNOWN, preserving the original decision, sanitized observation, evidence reference, exception IDs and `exception_changed_gate`. An already passing or optional control has no gate change.

A saved version 2 run contains its effective policy/provenance, target, evidence, evaluation timestamp, exception snapshot, bundle content hash, results and gate. `replay --run` uses these snapshots, never today's baseline, approvals or clock. It verifies the stored decision against recomputation. A different evaluator bundle fails explicitly: archive the package/source revision with artifacts and use that archived evaluator for historical versions. Source files `milestone2.py`, `catalog.py`, and `core.py` form the hashed decision bundle. Run snapshots are not cryptographically signed; integrity and authenticity require trusted artifact storage.

## PostgreSQL history

Install `python -m pip install -e '.[postgres]'`. Set APPSEC_DATABASE_URL in the environment; no DSN is printed. `appsec migrate` applies the packaged idempotent migration. Tables retain immutable policy versions, runs, evidence, per-control results and gates. Transactions and a database advisory lock serialize ingestion. Identical run IDs/content are a no-op; differing content under the same ID is rejected. Update/delete triggers prevent ordinary mutation. Database administrators can override database protections; production roles should also deny TRUNCATE and schema changes and separate migration privileges from ingestion privileges.

```bash
export APPSEC_DATABASE_URL=postgresql://USER:PASSWORD@localhost/appsec
appsec migrate
appsec ingest --run runs/m2/a.json
appsec ingest --run runs/m2/a.json  # safe retry
appsec history-replay --run-id demo-a
```

Offline commands do not import the optional PostgreSQL driver or contact a database. A disposable PostgreSQL 16 test checks repeated migration, ingestion/retry/conflict, immutable rows and stored replay:

```bash
python -m pip install -e '.[postgres]'
bash scripts/test-postgres.sh
```

The script creates and deletes its own container and database; it does not use a production database.

## Adding a fourth control

Add a stable catalog ID with a complete parameter schema, evidence type, scope and narrow claim. Extend strict policy/evidence validation and define each parameter's strengthening order in `resolve`. Implement an adapter that emits observations only, allowlisting all fields. Add the decision branch to the versioned evaluator, tests for missing/incomplete/mismatched evidence, inheritance, weakening and exceptions, and a replay fixture. Archive the previous bundle before releasing the new one; do not reinterpret older runs with changed semantics. Add a new explicit format version if the envelope contracts change.

## Observed checks

Before changes: Milestone 1 tests ran, six passed and two skipped (OPA/Gitleaks unavailable).

After changes:

```bash
.venv/bin/python -m unittest discover -s tests -v
python3 -m compileall -q appsec tests
bash -n scripts/demo-m2.sh scripts/test-postgres.sh
PATH="$PWD/.venv/bin:$PATH" bash scripts/demo-m2.sh > /tmp/appsec-m2-demo.log
```

Observed: 13 tests, 10 passed, 3 skipped; syntax checks and demonstration exit 0. Demo A and B each produce Gitleaks PASS, Django PASS, Semgrep FAIL with an active exception changing the gate to allow, and identical replay results. Tests cover stricter overrides, rejected weakening, partial/unknown-severity Semgrep, dynamic Django settings, exact expiry, current-baseline changes and old-run replay, plus existing version 1 fixture compatibility. The initial serialization replay test exposed result ordering; sorting control IDs fixed it and JSON round-trip replay is now tested.

`docker info` failed with permission denied for `/var/run/docker.sock`. PostgreSQL binaries and driver are absent; migrations/persistence have **not** been executed against PostgreSQL here. OPA/Gitleaks remain unavailable from Milestone 1. Real Semgrep execution has not been integration-tested here. These checks remain outstanding; no skipped test is counted as a pass. Existing `VALIDATION.md` retains the Milestone 1 record.

## Reproduce the two-repository demonstration

The two example repository directories have different static settings and overrides, sharing one baseline. Their evidence is explicitly synthetic, bound to a placeholder commit, and is a policy/replay demonstration rather than a claim of fresh scanner execution. The script regenerates all inputs and produces both saved runs. For production, replace observations with trusted collectors bound to actual commit SHAs.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
bash scripts/demo-m2.sh
appsec replay --run runs/m2/a.json
appsec replay --run runs/m2/b.json
```
