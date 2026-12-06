# Security-as-Code policy editing

Use appsec.yaml or appsec.yml. The YAML extension supplies schema completions and inline syntax/schema diagnostics. Save a policy to run CLI validation in a trusted workspace. The CLI reports semantic paths/locations for v3; legacy formats use migration validation.

Install the appsec CLI in your local environment. Set AppSec: Executable globally if it is not on PATH. Workspace-supplied executable settings are ignored. No shell is used; commands have a 20-second timeout and bounded output.

Preview selects trusted parent policies, the active application policy and explicit selectors. It does not download policies or publish changes. Compare selects two saved v3 policies and displays deterministic differences. Open Evaluation Result views an existing sanitized JSON file without claiming it has been replay-verified.

No credentials or remote requests are used by this extension. Full installed-VS-Code/YAML-extension testing requires a separate disposable editor environment.
