# Compatibility and local release

Migration 012 adds repository credential scopes, transactional idempotency receipts, plugin versions and append-only installation history. Apply owner migrations before API startup and reapply deploy/runtime-grants.sql. Existing CI credentials gain only runs:submit. No historical evaluator, policy or run-format migration is required.

Existing successful v1 responses stay unchanged. Errors add metadata while retaining detail. SDK clients use the new developer facade for standardized pages; old list envelopes remain supported. New user clients may use verified OIDC Bearer tokens. The proxy forwarded-token path is retained.

Legacy direct policy publication is deprecated, not removed; no sunset is announced. Migrate to draft → independent review → publish in the policy workspace. This adds review semantics and must not be replaced by a blind redirect.

API major 1, plugin ABI 1 and SDK version 0.1.0 are separate version axes. Exported OpenAPI and generated TypeScript must change together. SDK packages remain pre-1.0 while live/database/editor qualification is outstanding.

## Reproducible local builds

~~~bash
bash scripts/check-developer.sh
~~~

Outputs:
- dist/packages/appsec_sdk-0.1.0-py3-none-any.whl
- dist/packages/appsec-sdk-0.1.0.tgz
- dist/packages/appsec-governance-0.1.0.vsix

The Python wheel and npm package have no runtime dependency downloads. The VSIX is built as a local unsigned archive and declares the YAML extension dependency. Existing locked frontend tooling compiles TypeScript. No twine, npm publish, marketplace publish, git push or external resource creation occurs.

Before external release: run disposable PostgreSQL migration/concurrency tests, start the real local Keycloak-backed stack, run SDK smoke and browser tests, install VSIX in a disposable VS Code profile, verify schema completion/diagnostics, review licenses, signing/provenance, SBOM/vulnerability results, API/schema diff and version compatibility. Package publisher metadata and manifest digests do not establish publisher authenticity.

Idempotency receipts and plugin histories currently have no automatic TTL/purge. Establish an operator retention policy before sustained production use; never delete receipts inside the supported retry window. Plugin metadata is backed up through existing database backup/restore procedures.
