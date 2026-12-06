# Policy authoring, evidence and events

## VS Code

Build dist/packages/appsec-governance-0.1.0.vsix locally, then use VS Code Extensions → Install from VSIX. Install the maintained YAML extension declared by the package dependency; it supplies schema completion and syntax diagnostics. No marketplace installation or publication is performed by build scripts.

appsec.yaml/appsec.yml are associated with bundled v1/v2/v3 schemas. Save to run local CLI semantic validation in a trusted workspace. AppSec: Executable is a machine/global setting; workspace executable overrides are ignored. execFile uses argument arrays, no shell, a 20-second timeout and bounded output. Untrusted workspaces never run the CLI.

Commands:
- Validate Policy: saved file, schema/semantic diagnostics.
- Preview Effective Policy: select trusted parent files and the active application policy, then explicit application/environment/team/business-unit selectors.
- Compare Policy Versions: two saved v3 files, deterministic CLI diff.
- Open Evaluation Result: inspect a saved JSON file; opening it does not claim replay verification.
- Policy Documentation: bundled offline instructions.

The extension does not download policies, approve requests, publish policy or send tokens. Tests cover command wiring, trust behavior, argument construction and the actual local validation CLI. Installed-editor/YAML-extension end-to-end verification remains a separate release requirement.

## Contracts

Policy v1/v2 historical behavior is retained. V3 adds hierarchy, selectors and evidence requirements. Existing policy validation, baseline resolution and human review stay authoritative. See docs/milestone-7.md and the published policy schema.

Git run uploads use the sanitized version 2 run contract; matched values and snippets are forbidden. Cloud exports use their independent version 1 contract. Plugin normalization is not evidence approval and does not convert a cloud export into a Git gate result. See docs/milestone-12.md.

## Webhooks

Existing enterprise events include policy.published, evaluation.failed, drift.detected, approval.requested, exception.expiring, evidence.expiring, remediation.verified and report.ready. The sample notification plugin creates a local receipt only. External subscriptions/delivery remain in the explicitly configured enterprise integration module.

Existing GitHub remediation webhook authentication and delivery deduplication remain unchanged. A public SDK bearer token is not a webhook signature. Verify configured HMAC signatures and repository association using the existing provider route; do not add unsigned notification endpoints around plugins.
