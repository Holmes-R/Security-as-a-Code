# Milestone 4: detect, review, repair, verify

The workflow adds scheduled HSTS inspection and approved Git pull requests to the existing hosted application. It uses the unchanged Django collector, control ID `django.hsts`, Milestone 2 evaluator and version 2 run format. Milestones 1–3 CLI commands and authorization rules remain intact. New version 1 posture state wraps the runs; unsupported posture-state versions are rejected.

## Repeatable local demonstration

No Docker, identity provider, external Git credentials or PostgreSQL is needed for this state-machine/provider demonstration:

```bash
source .venv/bin/activate
PYTHONPATH=. python scripts/demo-m4.py
```

The script creates a new temporary **real Git repository**, records a passing baseline, commits a regression, runs the scheduler, generates a diff, records a separate approval, opens a fake/local PR, merges it as an operator, and verifies the actual merged commit. It deletes the temporary repository and saves the reviewable plan, observations and timeline to `runs/m4/demo.json`. Repeating it never touches an existing repository.

Observed output on 2026-12-04:

```text
1. Baseline: pass
2. Regression: fail observed_configuration_change
3. Proposed diff:
--- a/settings.py
+++ b/settings.py
@@ -3 +3 @@
-SECURE_HSTS_SECONDS = 0  # retain this comment
+SECURE_HSTS_SECONDS = 7200  # retain this comment

4. Approved exact digest and opened one local PR: pr_open
5. Merge alone leaves finding: open
6. Matching merged-revision verification: pass finding: closed
Timeline and exact plan saved: runs/m4/demo.json
```

The actors in this direct Python demonstration are simulated; API role enforcement uses the real membership checks described below and is covered by supplied PostgreSQL tests. No GitHub operation is performed by this script.

## Dashboard demonstration with a disposable local repository

Requires functioning Docker daemon access and package/image downloads. This creates a new local repository in a dedicated Compose volume, not in the project checkout or an external repository. The seed refuses to overwrite an existing demo repository.

```bash
docker compose up --build -d
docker compose exec -T api python - < scripts/seed-hosted.py
# Initialize only the dedicated local integration volume for the non-root service user.
docker compose run --rm --user root api sh -c 'mkdir -p /repos/demo && chown -R appsec /repos'
docker compose exec -T api python - < scripts/seed-m4-hosted.py
```

Open **http://localhost:4180**. Use Milestone 3's local Keycloak accounts:

1. Sign in as `admin` / `local-admin`. Applications → View runs for posture-demo → **Posture & remediation**. The staging environment already contains a passing baseline and regression. Click **Propose HSTS fix**, inspect the exact diff, policy digest and base commit.
2. In a separate browser session sign in as `approver` / `local-approver`. Open the same screen and click **Approve exact plan**. Self-approval is prohibited; the admin who proposed it cannot approve it.
3. Return to admin and click **Open or reconcile pull request**. The finding remains open. The local PR relationship and approval appear in the timeline.
4. Explicitly simulate an operator merge of this disposable local PR:

   ```bash
   docker compose exec -T api python - < scripts/merge-local-m4.py
   ```

5. Click **Verify actual merged revision**. Only a passing fresh observation closes the finding. Expand post-merge verification and inspect the audit timeline. API writes, approvals and merges alone cannot close it.

For continuous scheduling and merged-PR polling, enable the optional worker after initialization:

```bash
docker compose --profile posture up -d posture-worker
```

The application screen exposes schedule configuration using an organization policy UUID, operator-registered integration name, and interval in seconds. It never accepts repository paths, provider URLs or tokens from tenants. Published organization policies supply the schedule's trusted policy. For each registered repository, schedules are isolated by application and environment; one repository per application/environment is sufficient for the first supported remediation. The selected repository is part of comparison compatibility as well.

## Scheduling, retries and drift

The worker polls every 10 seconds. Each schedule uses UTC epoch-aligned interval slots, minimum 30 seconds, default 3600. It persists the slot, attempt count and retry time. Incomplete/failed collection retries after 10 and 20 seconds, at most three attempts in a slot; the next slot starts a new evaluation. A long outage therefore stays visible rather than turning into a pass. If the branch revision itself cannot be resolved, an explicit collector-failure timeline event is recorded; no fabricated revision or successful scan is claimed.

PostgreSQL `FOR UPDATE SKIP LOCKED` ensures only one worker owns a schedule transition. API actions acquire the same schedule row lock. The lock spans provider operations, keeping concurrent publishers serialized. Event IDs and observation hashes deduplicate repeated deliveries; conflicting content under an existing event ID is rejected. At most one open finding exists in a schedule's supported HSTS/control/scope episode, even across retries. A passing ordinary scheduled observation cannot close an existing finding.

Every completed evaluation records application, environment, repository, actual revision, control, committed-tree scope, full policy content digest, collector version/ruleset and the original version 2 run. Immutable observation and timeline tables supplement Milestone 2 history; the runs are also linked into the existing hosted run-history screen. The schedule summary JSON is a materialized mutable state; it is not the sole audit record. Migrations are applied idempotently at API/worker startup. The worker currently collects **HSTS evidence only**: if a policy includes other mandatory controls, their absent evidence remains UNKNOWN in the full run rather than being fabricated as passing. Finding closure concerns the original HSTS control, not a claim that the entire application gate passes.

Comparisons require equal application, environment, repository, control and scope:

| Classification | Meaning |
| --- | --- |
| initial_observation | No compatible previous observation |
| observed_configuration_change | Complete inspected HSTS data changed, with stable policy/collector |
| policy_change | Policy version changed while complete inspected data/collector stayed stable |
| loss_of_evidence | Static configuration can no longer be resolved; no pass inferred |
| evidence_collection_failure | Repository/collector read failed; outage explicitly retained |
| evidence_restored | Complete evidence became available after an incomplete observation |
| collector_change | Collector identity changed; no claim that repository configuration caused it |
| uncertain_multiple_inputs | Several factors changed; all factors are reported without assigning a single cause |
| unchanged / incompatible | No observed input change / comparisons cannot be made |

The comparison observes the configuration setting. It does not infer deployed environment state from an environment label. Multiple environments may inspect the same committed file with separate policies/schedules.

## Supported fix and approval boundary

The only automated fix raises one existing nonnegative integer-literal `SECURE_HSTS_SECONDS` assignment to the policy minimum. Simple assignments and annotated assignments are supported within the existing collector's conservative literal-only settings-module subset. The planner rejects repeated/chained assignments, missing settings, dynamic/imported/conditional values, unsupported modules and nonregular files, with a manual-action explanation. No repository code, hooks or filters execute. UTF-8 byte offsets replace only the number; unrelated settings, whitespace and comments are preserved. The review diff has zero context lines and includes only the modified setting line. No complete source file is exported into workflow state.

The immutable plan content binds repository, application, environment, file, base commit, source/result hashes, full policy/version, collector, scope, control, finding, expected pass/minimum and the exact diff. Its SHA-256 digest is the plan ID and branch key. Approval records approver subject, server time, Boolean decision and the exact digest. Plans are not edited in place. A changed base, policy or diff invalidates approval; generate and review a new plan. Creating a replacement supersedes older active plans for that finding; previously opened superseded PRs remain visible and should be closed by a human.

| Plan status | Meaning |
| --- | --- |
| proposed | Awaiting exact-plan review |
| approved | Approved; publication still requires current permissions and unchanged inputs |
| declined | Reviewer rejected the proposal; cannot publish |
| stale | Base, policy or diff changed; fresh plan/approval required |
| superseded | Replaced by another plan for the same finding |
| failed | Provider write failed or response was lost; retry reconciles deterministic external identifiers |
| pr_open | Associated reviewable PR exists; finding stays open |
| verification_failed | Merge exists, but matching verification failed/was unknown; finding stays open |
| verified | Actual merged revision passed matching verification; finding closed |

Before any provider write, the API rechecks the caller's manage permission, the approver's **current** approve permission, stored approval/digest, base revision, policy and reconstructed diff/content hashes. The local provider verifies the base ref atomically when creating its branch. GitHub checks the base before branch and PR writes and again after publication. GitHub does not offer a transaction spanning base-ref checks and PR creation: if the base moves during that window, the workflow marks the plan stale and retains the external PR relationship for human reconciliation, rather than treating it as a valid applied fix. Protected branches and review remain essential; no integration method automatically merges or bypasses protection.

Retries use deterministic `appsec/<plan-digest>` branches and search PRs in all states before creation. Recovery validates that an existing branch/PR has only the approved one-file change. Lost responses therefore reconcile the existing PR rather than opening another. Ordinary source edits to a PR are reviewed by humans; a changed recovered diff cannot be silently republished as the approved plan.

## Verification and notifications

The local and GitHub providers expose the same `head`, `read`, `open_pr`, and `merged` interface. Verification asks the provider for the PR's actual merged SHA, not its branch head, a CI-supplied SHA, a successful HTTP response or a webhook merge flag. It reruns the original collector/control/policy and closes only if the result is PASS with complete evidence matching repository, SHA, scope, file and collector. Exceptions cannot substitute for this pass. A newer schedule policy makes the old plan stale and leaves the finding open even if it passed its earlier policy. Failed/unknown verification records its reason and can be retried under a new verification event after recovery. Successful verification is idempotent.

Default operation polls for merges once per minute per open/failed-verification plan. Optional GitHub notifications use:

```text
POST /api/v1/integrations/{integration}/github/events
X-Hub-Signature-256: sha256=...
X-GitHub-Delivery: unique-delivery-id
X-GitHub-Event: pull_request
```

The route authenticates the **raw body** using the integration's repository-specific HMAC secret, verifies payload repository identity, and uses only the PR number as a notification. It never trusts source, diff, merge SHA or merge success from the payload. A durable delivery-ID/hash ledger deduplicates retries and rejects conflicting payload reuse. The same schedule lock protects webhook and poll processing. Errors roll back the delivery so a provider outage can retry; polling remains a fallback. No unsigned webhook can approve, publish, merge or close a finding.

## Authorization and API

Existing tenant membership rules are reused. Developers and approvers can read posture, evidence, diffs and timeline in their organization. Managers/admins configure schedules, propose, publish and trigger verification; approvers/admins approve or decline another person's proposal. CI upload tokens do not grant remediation access. API actions use the same role checks even if a UI button is hidden.

All routes below start with `/api/v1/repositories/{repo}/posture`:

| Method / suffix | Permission / action |
| --- | --- |
| GET empty suffix | read schedules |
| GET /{environment} | read full state and audit timeline |
| PUT /{environment} | manage; `{policy_id, integration, interval}` |
| POST /{environment}/evaluate | manage; evaluate a due slot, respecting deduplication/retry timing |
| POST /{environment}/plans | manage; `{finding_id}` |
| POST /{environment}/plans/{digest}/approve | approve; `{digest, approved}` |
| POST /{environment}/plans/{digest}/publish | manage plus current approver permission recheck |
| POST /{environment}/plans/{digest}/verify | manage; `{event_id}`; provider-resolved merged SHA only |

The dashboard includes loading/error/empty states, exact diff and approval digest, explicit plan states, finding status, PR relationship, verification detail, and ordered audit timeline. The read endpoint is sufficient for an authorized consumer to trace every stage. Existing run detail/export behavior is unchanged.

## Enabling the real GitHub provider

Live operations are opt-in. No external repository was created, changed or used for verification here. An operator must explicitly authorize a disposable target before any live test.

1. Create a GitHub App installation limited to the selected repository (or a fine-grained token restricted to that single disposable repository). Required repository permissions: **Contents read/write**, **Pull requests read/write**, and normal metadata read. No Actions, Workflows, administration or branch-protection bypass permission is needed. An external credential broker should refresh short-lived installation tokens. This implementation reads the current token from a named environment variable; it does not mint or persist GitHub App private keys.
2. Configure protected base-branch review and required checks. The integration only creates new `appsec/<digest>` refs and PRs; it contains no GitHub merge implementation and never updates the protected base ref.
3. Put a registry file outside every evaluated checkout, owned by the operator and mounted read-only into both API and worker. For example:

   ```json
   {
     "github-disposable": {
       "provider": "github",
       "repository": "OWNER/APPSEC-DISPOSABLE",
       "branch": "main",
       "token_env": "APPSEC_DISPOSABLE_TOKEN",
       "webhook_secret_env": "APPSEC_DISPOSABLE_WEBHOOK_SECRET"
     }
   }
   ```

   Set APPSEC_INTEGRATIONS_FILE to that path and supply the referenced secrets securely in API/worker environments. Register the exact same repository identity in the application. The registry prevents a tenant from changing a token's authorized repository, URL or local path. The sample Compose registry enables **only** the disposable local provider.
4. Publish an HSTS policy and configure its schedule with that integration name. Propose/approve via separate members, open the PR, review and merge manually in GitHub. The service must retain access to read the merged commit for verification. For webhooks, configure the HTTPS notification URL above, repository-specific secret and Pull requests events; otherwise use polling.

See GitHub's [Git reference API permissions](https://docs.github.com/en/rest/git/refs), [pull request API](https://docs.github.com/en/rest/pulls/pulls), and [fine-grained token permissions](https://docs.github.com/en/rest/authentication/permissions-required-for-fine-grained-personal-access-tokens). The remote provider supports GitHub.com, a single base branch with a simple alphanumeric/underscore/hyphen name, UTF-8 regular settings files up to 1 MB, and untruncated Git tree responses. Other providers, submodule/symlink settings, dynamic Django configuration and deployed HTTP header remediation require manual action or another adapter.

## Observed verification and outstanding checks

Baseline regression suite before changes: 18 tests, 14 passed, 4 skipped. Final commands:

```bash
.venv/bin/python -m unittest discover -s tests -v
PYTHONPATH=. .venv/bin/python scripts/demo-m4.py
python3 -m compileall -q appsec tests scripts
docker compose --profile posture config --quiet
/tmp/appsec-esbuild/bin/esbuild web/src/main.tsx --bundle --format=esm --outdir=/tmp/appsec-web-build
opa test appsec/policy.rego tests/policy_test.rego -v
(cd web && npm run build)
docker info
```

Observed:

- **34 Python tests: 29 passed, 5 skipped.** Passing tests include the full real-local-Git lifecycle, outage and bounded retry handling, policy-only and uncertain changes, dynamic/repeated settings, exact diff, stale base/digest/policy, revoked approver permission, rejection, duplicate event/verification delivery, lost provider response recovery, bad/unknown post-merge verification, and refusal to close on API write or merge alone. GitHub interface tests use mocks only. Raw-body HMAC tampering is tested.
- The repeatable Git demonstration completed with the output above. Python compile checks and Compose/profile configuration validation returned exit 0. React/TypeScript source bundled successfully with cached esbuild, React and ReactDOM; this is not full TypeScript/browser verification.
- Existing OPA/Gitleaks integrations and PostgreSQL history/hosted/posture API tests were skipped because their tools/database are unavailable. `opa test` returned 127 (`opa: command not found`). `npm run build` returned 127 (`tsc: command not found`); normal package downloads remain unavailable from this environment.
- `docker info` returned permission denied for `/var/run/docker.sock`. Therefore migration 003, hosted schedule locks/authorization, persistent webhook delivery, the dashboard browser flow and the Compose worker have **not** been integration-verified here. No skipped check is counted as a pass. Live GitHub provider writes, merge notifications and remote concurrency behavior remain **unverified**.

With Docker/network access, run the full disposable database suite and seeded browser test:

```bash
python -m pip install -e '.[web,test-web]'
bash scripts/test-postgres.sh
# Initialize the local Compose repository and memberships using the dashboard setup above.
cd web
npm install
npm run build
npx playwright install chromium
# Keep posture-worker stopped during this deterministic browser test; it clicks Verify itself.
APPSEC_POSTURE_E2E=1 npm run test:e2e -- tests/posture.spec.ts
```

The browser test is opt-in because it performs an explicitly local fake-provider merge and requires the disposable seed. It checks admin proposal, developer restrictions, separate approver review, PR creation, merged-revision verification and the visible closure timeline. It never runs against a live provider. Default Milestone 3 browser tests remain independent of this seed.
