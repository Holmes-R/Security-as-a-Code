# Observed validation — 2026-12-04

Implementation is present; full acceptance is **not yet verified**. This environment has Python 3.14 and Git, but neither OPA nor Gitleaks. DNS access to GitHub and PyPI is unavailable. No successful real-tool policy decision or GitHub integration is claimed.

The workspace initially contained no project files or usable Git metadata (`git status --short` returned “not a git repository”). Its protected placeholder directories were preserved. No Git initialization, commit, remote push or GitHub configuration change was attempted in the project directory. Tests created separate real Git repositories in temporary directories.

## Commands and results

1. Initial dependency setup:

   ```bash
   python3 -m venv .venv
   .venv/bin/pip install 'PyYAML==6.0.2' 'pytest==8.3.5'
   ```

   Failed: PyPI DNS resolution unavailable. The final tests use standard-library unittest, not pytest. Existing cached PyYAML 6.0.4 and setuptools wheels were recovered locally into the virtual environment; the final package pins PyYAML 6.0.4.

2. Editable package installation with cached dependencies:

   ```bash
   .venv/bin/pip install --no-deps --no-build-isolation -e .
   .venv/bin/appsec validate --format json
   ```

   Installation succeeded: `appsec-0.1.0`. Validate returned `{"valid": true}`, exit 0.

3. Python tests:

   ```bash
   .venv/bin/python -m unittest discover -s tests -v
   ```

   `Ran 8 tests`, `OK (skipped=2)`: six passed; real OPA fixture evaluation and real OPA/Gitleaks audit/replay integration skipped because executables are absent. Passing tests exercise policy validation paths, all evidence fixtures, malformed records, real Git blob materialization, dirty working-tree exclusion, export-ignore resistance, findings exit 42, failed/missing reports, scanner-output sanitization, and preserving evidence when OPA fails. The sanitizer test supplies a fake native scanner report containing a synthetic match in multiple fields and a filename; the value is absent from CLI output and both exported artifacts. This is an adapter test, not proof of a real Gitleaks scan.

4. Syntax checks:

   ```bash
   python3 -m compileall -q appsec tests
   bash -n scripts/install-tools.sh scripts/acceptance.sh
   ```

   Both returned exit 0.

5. Tool installation and Rego test attempt:

   ```bash
   bash scripts/install-tools.sh /tmp/appsec-tools
   opa test appsec/policy.rego tests/policy_test.rego -v
   ```

   Installer returned exit 6: `curl: (6) Could not resolve host: github.com`.
   Rego test command returned exit 127: `opa: command not found`. Rego tests are supplied but have not run here.

6. Installed CLI against a real local Git repository (exact commands):

   ```bash
   demo_repo=$(mktemp -d /tmp/appsec-demo.XXXXXX)
   git -C "$demo_repo" init -q
   git -C "$demo_repo" config user.name AppSec
   git -C "$demo_repo" config user.email appsec@example.invalid
   printf 'hello\n' > "$demo_repo/hello.txt"
   git -C "$demo_repo" add hello.txt
   git -C "$demo_repo" commit -qm clean
   commit_sha=$(git -C "$demo_repo" rev-parse HEAD)
   .venv/bin/appsec audit --repo "$demo_repo" --commit "$commit_sha" \
     --repository-id example/repository --out "$demo_repo/run" --format json
   printf 'audit exit=%s\n' "$?"
   .venv/bin/appsec evaluate --commit "$commit_sha" --repository-id example/repository \
     --evidence "$demo_repo/run/evidence.json" --format json
   printf 'evaluate exit=%s\n' "$?"
   ```

   Both returned exit 2 and identical results:

   ```json
   {"control_id":"secrets.no_findings","decision":"unknown","evidence_ref":"sha256:39acfae754f402455b984894c530bb1012720eeb1a42094fa7c8dc90d51ff13b","reason":"evaluation unavailable: OPA execution failed or tool missing"}
   ```

   Evidence was bound to the real commit, with status `error` because Gitleaks is missing. This verifies CLI wiring, artifact retention and fail-closed behavior; it does not satisfy fresh/replay agreement for successful scans.

## Outstanding acceptance

With network access, follow README installation and run `bash scripts/acceptance.sh`. It requires both executables, runs Python and Rego tests, and verifies clean/finding/incomplete/wrong-commit CLI exit codes. The real integration test verifies fresh/replay equivalence and absence of the synthetic matched value from successful real scan artifacts.

An administrator must enable the trusted workflow, configure an active required-workflow ruleset and protected source branch, and verify clean/finding/fork/policy-removal/same-name-spoof PR scenarios and artifact retention. Those settings and remote integration checks are not performed by this local implementation. See README for the trust model, required plan capabilities and merge-queue limitation.
