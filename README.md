# Security-as-Code

Evaluate a commit locally, publish sanitized decisions, review exceptions and verify approved Django configuration changes. The hosted dashboard reads PostgreSQL history through FastAPI.

Run `bash scripts/local.sh` with Docker Compose and curl to start the development stack. Open http://localhost:4180 and sign in as `admin` with the local-only password `local-admin`.

Run `bash scripts/local.sh demo` for a separate disposable browser demonstration on ports 4181/8081. Override with APPSEC_WEB_PORT and APPSEC_IDENTITY_PORT. Install the [demo dependencies](docs/local-development.md) first.

- [Architecture and data flow](docs/architecture.md)
- [Module status and evidence](docs/implementation-status.md)
- [Test commands](docs/testing.md)
- [Open limitations](docs/known-limitations.md)

## Version 1 CLI

`appsec` evaluates one mandatory control, `secrets.no_findings`, against an exact Git commit. Its claim is:

> The configured scanner found zero matches in the files scanned at this commit.

A pass is not a claim that the repository has no secrets. Gitleaks 8.24.2 scans the **committed-tree**: regular Git blobs in the requested commit, including dotfiles. History, uncommitted files, symlinks, submodule contents and LFS object contents are excluded (LFS pointers are ordinary blobs). Gitleaks's built-in detection rules, allowlists and binary handling still apply. Archives and encoded payloads are not recursively decoded. The scan uses a temporary materialized checkout built from `ls-tree` and `cat-file`; Git hooks, filters, attributes and candidate code never execute.

## Inputs and decisions

The version 1 [appsec.yaml](appsec.yaml) has exactly `version`, `application`, and `controls`. The sole control requires `mandatory: true` and `scope: committed-tree`. Other versions, controls, fields, duplicate YAML keys, aliases forming cycles and incorrect types are rejected with schema field paths. Policy changes cannot make this control optional.

Evidence JSON version 1 has exactly these fields:

| Field | Meaning |
| --- | --- |
| `version` | Integer `1` |
| `repository` | Explicit logical repository identity, e.g. `owner/repo`; no credentials |
| `commit` | Full resolved Git commit SHA |
| `scope` | `committed-tree` |
| `scanner` | `name: gitleaks`, exact scanner `version`, `ruleset_version` (SHA-256 of bundled TOML) |
| `status` | `complete`, `interrupted`, or `error` |
| `findings` | List of `path_sha256`, positive integer `start_line`, `end_line` |

Scanner version also binds the bundled default rules. The explicit TOML, empty ignore file, clean scanner environment, and disabled inline `gitleaks:allow` suppressions prevent candidate configuration from waiving findings. Version mismatches and invalid reports are errors. Findings use scanner exit **42**; other nonzero exits are execution failures. Even exit 0 requires a valid empty report. Timeouts are incomplete scans.

Paths are SHA-256 hashes of repository-relative path bytes; filenames themselves could contain secrets. For local investigation, hash a candidate path (without a newline) and compare it to the location digest. Reports never copy rule descriptions, matches, snippets or arbitrary scanner fields. The native report is captured in memory via a Linux anonymous file descriptor, sanitized immediately, and not saved. Scanner stdout/stderr and parser errors are suppressed. Temporary source checkouts are private and removed after scanning. This implementation targets POSIX systems; the installer targets Linux x86_64.

[policy.rego](appsec/policy.rego) is the only control decision implementation, invoked by both audit and replay:

| Evidence | Decision | CLI exit |
| --- | --- | --- |
| Complete, matching identity/commit/scope/scanner/ruleset, zero findings | PASS | 0 |
| Complete, matching scan, findings | FAIL | 1 |
| Missing, malformed, incomplete or mismatched saved evidence | UNKNOWN (mandatory block) | 1 |
| Invalid policy/arguments, Git/OPA failure, fresh scanner failure/timeout, output I/O failure | Error or UNKNOWN | 2 |

Each decision includes `control_id`, `decision`, `reason`, and `evidence_ref` (SHA-256 of canonical sanitized evidence, or `unavailable`). `audit --out` and `evaluate --out` write only sanitized `evidence.json` and `run.json`; run.json includes normalized policy, expected target and decision. If OPA is unavailable, collected evidence is still retained with an explained unknown result. Failures before collection may produce no artifact.

Replay requires an independently supplied expected repository ID and full commit SHA. It never contacts Git, GitHub or Gitleaks. It still requires the local OPA executable and the same evaluator/ruleset version. Evidence is not signed: offline evaluation checks consistency, not authenticity of a file supplied by an adversary. Repository identity is supplied by the caller; CI obtains it from GitHub's event context.

## GitHub Actions trust and administrator setup

[The example workflow](.github/workflows/appsec.yml) uses `pull_request_target`, `contents: read`, SHA-pinned actions, no deployment credentials, no persisted checkout credentials, and no candidate builds, package installation, scripts or imports. The workflow definition comes from GitHub's trusted base context. **The event's exact `pull_request.base.sha` supplies the evaluator, mandatory appsec.yaml, bundled Rego, Gitleaks configuration and tool installer.** The scanned revision is the event's exact `pull_request.head.sha`, not the merge commit. Candidate content is data in a separate directory. Installation and execution happen only from `trusted/`; the candidate's appsec.yaml, workflows and scanner config do not control this run. No PR caches are restored or written. Sanitized artifacts are retained for 14 days, including failed policy decisions.

An administrator must:

1. Merge this implementation into the protected base branch and enable Actions. Where an Actions event policy blocks `pull_request_target`, explicitly permit this reviewed workflow. No secret or write-capable token is required.
2. Configure an **active organization ruleset requiring this specific workflow**, selected from its protected trusted source branch, for all protected PR target branches. Require PRs and restrict bypass/direct pushes. This workflow-identity requirement is the supported enforcement setup: a PR adding another job with the same display name must not substitute for it. A status-check name alone is not an equivalent anti-spoofing guarantee. If required workflows are unavailable on your plan, equivalent enforcement through a separately trusted GitHub App is outside this milestone; do not claim this example is an unwaivable gate based only on its name.
3. Protect changes to the trusted evaluator, policy, ruleset and workflow through required maintainer review. Trust changes after merge are an administrator/maintainer responsibility.
4. Verify in GitHub with clean and synthetic-finding PRs, including a fork PR, a PR that edits/removes the policy, and a same-name check spoof attempt. Confirm the exact required workflow blocks fail/unknown and the artifact contains no matched value. Trigger a new run for existing PRs after enabling the rule. Merge queues are not supported by this PR-head-only example.

These are GitHub-side settings; checking in YAML does not enable merge protection. No remote repository or administrator configuration was changed or tested here. See GitHub's [required workflow rules](https://docs.github.com/en/enterprise-cloud@latest/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets), [ruleset troubleshooting](https://docs.github.com/en/enterprise-cloud@latest/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/troubleshooting-rules), and [pull_request_target security guidance](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target).

## Tests and reproducible acceptance

```bash
python -m unittest discover -s tests -v
opa test appsec/policy.rego tests/policy_test.rego -v
bash scripts/acceptance.sh
```

The acceptance script requires real tools before running tests, so missing binaries cannot silently count as full acceptance. Python integration tests create a real temporary Git repository, scan clean and synthetic-finding commits, compare fresh/replayed decisions and assert the synthetic value is absent from artifacts and terminal output. Fixtures cover clean, finding, interrupted and wrong-commit evidence. Rego tests cover missing/malformed evidence and mismatched repository, scanner and ruleset. Unit tests also check dirty working-tree isolation, export-ignore resistance and discarded scanner output. [VALIDATION.md](VALIDATION.md) records exact observed commands and outstanding checks.

## Install to first explained decision

On Linux x86_64 with Python 3.11+, Git, curl and tar:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
bash scripts/install-tools.sh "$PWD/.tools"
export PATH="$PWD/.tools:$PATH"
appsec validate --policy appsec.yaml

# Substitute a real local repository and its logical identity.
repo=/path/to/your/repository
sha=$(git -C "$repo" rev-parse HEAD)
appsec audit --repo "$repo" --commit "$sha" --repository-id example/repository \
  --policy appsec.yaml --out runs/first
appsec evaluate --policy appsec.yaml --commit "$sha" --repository-id example/repository \
  --evidence runs/first/evidence.json --format json
```

Both commands explain the same decision for identical inputs. Exit 1 blocks on findings or unavailable matching evidence; exit 2 indicates an operational/input error. A quick offline example after installing OPA is `appsec evaluate --repository-id example/repository --commit aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --evidence fixtures/clean.json`.

Milestone 2 adds organization inheritance, multiple controls, trusted exceptions and PostgreSQL history through additive CLI commands. See [MILESTONE2.md](MILESTONE2.md) for contracts, verification status and the two-repository demonstration commands.

Milestone 3 adds a local multi-tenant dashboard/API with Keycloak sign-in, scoped CI uploads and PostgreSQL history. See [MILESTONE3.md](MILESTONE3.md) for setup, local accounts, authorization, API routes, backup/restore and verification gaps. Start with `docker compose up --build -d`; the local application URL is http://localhost:4180.

Milestone 4 adds scheduled Django HSTS drift detection, exact-diff approval, local/GitHub PR providers and merged-revision verification. Run `PYTHONPATH=. python scripts/demo-m4.py` for the disposable local Git demonstration. See [MILESTONE4.md](MILESTONE4.md) for dashboard setup, provider permissions, audit semantics and observed verification limits.

Milestone 6 adds production configuration, roles/audit, durable jobs, bounded pooling, observability and separate production packaging. Start with the [production readiness report](docs/production-readiness.md), [deployment runbook](docs/production-deployment.md), and [measured performance](docs/performance.md). Production startup requires external PostgreSQL/OIDC/TLS/secrets and immutable release images; it is not the development Compose stack.

The expanded [Milestone 6 completion report](docs/milestone-6.md) includes administration, invitations, audit/job screens, quality checks, observed results and the proposed commit message.

Advanced policy management adds v3 authoring, hierarchical requirements, independent review/publication, simulations and pinned offline bundles. Run `bash scripts/demo-policy.sh` for the synthetic local workflow, or open **Policy workspace** in the dashboard. [Specification, setup, commands and verification](docs/milestone-7.md).

Compliance governance links framework references, internal controls, sanitized evaluation evidence and independent reviewer assessments. Run `.venv/bin/python scripts/demo-compliance.py` and see [the compliance report](docs/milestone-8.md).

## Analytics

Analytics dashboards and owner-scoped report history are available under **Analytics**. See [analytics setup, formulas and results](docs/milestone-9.md).

## Enterprise integrations

Enterprise integration registration, delivery queues and mock connector demonstration are available. Run `.venv/bin/python scripts/demo-integrations.py`; see [implementation scope and live-provider gaps](docs/milestone-10.md).

## Multi-cloud governance

Import authorized sanitized AWS, Azure, Google Cloud and Kubernetes exports. Run the offline demo:
~~~bash
.venv/bin/python scripts/demo-cloud.py
~~~
Or select Cloud governance in the local dashboard. Decisions describe inspected exports; the platform performs no direct cloud changes. [Setup, contracts and verification](docs/milestone-12.md).

## Developer platform

Use the [developer portal](docs/developer/README.md) for API v1, Python/TypeScript SDKs, plugin development and local VS Code tooling. Build packages without publishing:
~~~bash
bash scripts/check-developer.sh
~~~
The dashboard's Developer platform screen manages independently reviewed, disabled-by-default declarative plugins. [Implementation and verification](docs/milestone-13.md).

## SaaS and enterprise deployment

Enable the commercial layer with `APPSEC_SAAS_ENABLED=true`. Signup, plans/entitlements, usage
metering, sandbox billing, the customer portal and the platform administration portal are available
in the dashboard. Billing is sandbox-only (`mock`, `sandbox-gateway`, `stripe-test`); no real payment
is processed.
~~~bash
# Disposable PostgreSQL verification: unit + DB tests, demo and release checks
bash scripts/check-saas.sh
~~~
Hosted and self-hosted installations share the same images and migrations. Self-hosted manifests are
in `deploy/kubernetes/` and the Helm chart in `deploy/helm/appsec/`; use
[docs/runbooks/upgrade-rollback.md](docs/runbooks/upgrade-rollback.md) before upgrading. Customer help
is in [docs/customer/README.md](docs/customer/README.md), API/extension details in
[docs/developer/saas.md](docs/developer/saas.md), and the full report in
[docs/milestone-14.md](docs/milestone-14.md).
