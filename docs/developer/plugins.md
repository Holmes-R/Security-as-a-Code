# Declarative plugin ABI 1

Plugins are versioned data packages interpreted by reviewed host implementations. No uploaded Python/JavaScript, subprocess, network endpoint, remote schema reference or arbitrary HTML is executed. This is intentionally a declarative extension boundary, not a claim that arbitrary in-process third-party code can be sandboxed.

A manifest contains manifest_version, name, semantic version, publisher, description, kind, required_capabilities, compatibility, configuration_schema, payload and integrity. The published JSON Schema is appsec/plugin-manifest-v1.schema.json.

| Kind | Required capability | Host result |
|---|---|---|
| evidence_importer | evidence:normalize | Validated synthetic cloud snapshot; not persisted automatically |
| policy_template | policy:draft | Schema-valid policy draft; not published |
| compliance_mapping | compliance:suggest | Partial mapping candidate requiring normal review |
| report_exporter | report:export | CSV from allowlisted control/decision rows |
| notification | notification:local | Local event receipt; no external delivery |
| dashboard | dashboard:card | Escaped text title/description; no executable component |

Capabilities must match the single capability for the kind. Configuration schemas support only a closed object with properties, required and additionalProperties:false; properties have a primitive string/integer/boolean type. No remote refs/default execution are supported. Configuration values are invocation-local and are not written to installation history. Do not use this interface as a secret store.

Compatibility is exactly appsec-plugin/1. Integrity is SHA-256 of canonical manifest JSON excluding integrity. It protects exact content, not publisher identity: publisher is a declaration and packages are unsigned. Independent review is the trust decision.

Registration requires manage permission and creates a pending, disabled version. Re-registering exact name/version/digest returns its identity; altered content requires a new version. Review requires approve permission, a different actor, the exact digest and a comment. Approval does not enable the plugin. Managers explicitly enable approved versions. Disable/deprecate stops later invocations. Deprecated/rejected versions cannot be enabled; register a new version for further review.

Invocation requires request permission and rechecks enabled state, integrity and compatibility under a row lock. Returned data remains advisory/unpersisted until passed through normal authorized domain APIs. Plugins do not inherit database credentials, domain mutation permissions or approval authority. Uploaded invocation data is not fetched from other organizations by the plugin runtime.

Registry API:
- GET/POST /api/v1/orgs/{org}/plugins
- GET /{plugin}, GET /{plugin}/history
- POST /{plugin}/review: digest, approve, comment
- PUT /{plugin}/state: enabled, optional deprecate
- POST /{plugin}/invoke: configuration object, payload object

The Developer platform screen supports inspection, exact-version review, enable/disable, deprecation, installation history and invocation. History and existing audit events retain actor/action/digest. Comments are stored as reviewer-authored text, not treated as instructions.

Working examples are in examples/plugins. Run all six without credentials:
~~~bash
.venv/bin/python scripts/demo-plugins.py
~~~
The evidence importer input is examples/cloud/aws.json. CSV input is {"rows":[{"control":"django.hsts","decision":"unknown"}]}. Local notification input is {"event":"evaluation.failed","reference":"synthetic-run"}. Other samples take an empty payload/configuration.

Adding a new executable host adapter requires normal code review, tests, a declared capability and ABI compatibility review. Registering a manifest alone cannot invent new privileges or code handlers.
