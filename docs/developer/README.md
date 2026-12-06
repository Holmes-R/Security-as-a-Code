# Developer portal

Security-as-Code API v1 exposes deterministic governance records. SDKs and plugins do not override evaluation, policy approval or repository authorization.

| Guide | Contents |
|---|---|
| [API](api.md) | Versioned contracts, authentication, errors, pagination, retries and scopes |
| [SDKs](sdks.md) | Python/TypeScript installation and examples |
| [Plugins](plugins.md) | ABI, manifests, capabilities, review and sample extensions |
| [Authoring](authoring.md) | VS Code, policy/evidence formats and webhooks |
| [Migration and release](migrations.md) | Compatibility, migration 012 and local distributions |
| [OpenAPI snapshot](openapi.json) | Generated shared schemas and operation reference |

Start the existing development stack with bash scripts/local.sh start. Open http://localhost:4180 and select Developer platform. The authenticated, script-free API reference is at /api/v1/developer/reference and its contract at /api/v1/developer/openapi.json. These work through the existing proxy without a CDN. FastAPI also exposes its default docs directly on the backend; the frontend proxy does not route those default paths.

The written reference is source-controlled; it is not a separate documentation microservice.
