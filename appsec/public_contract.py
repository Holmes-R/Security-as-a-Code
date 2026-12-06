"""Additive API error/lifecycle metadata without replacing historical response bodies."""

import json


class PublicContract:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope["path"].startswith("/api/v1/"):
            return await self.app(scope, receive, send)
        start = None
        chunks = []

        async def wrapped(message):
            nonlocal start
            if message["type"] == "http.response.start":
                start = message
                headers = list(message["headers"])
                headers.extend(
                    [(b"api-version", b"1"), (b"x-api-lifecycle", b"stable")]
                )
                if (
                    scope["path"].endswith("/policies")
                    and "/developer/" not in scope["path"]
                    and "/cloud/" not in scope["path"]
                ):
                    headers.extend(
                        [
                            (b"deprecation", b"@1796428800"),
                            (
                                b"link",
                                b'</api/v1/developer/lifecycle>; rel="deprecation"',
                            ),
                        ]
                    )
                start = {**message, "headers": headers}
                if message["status"] < 400:
                    await send(start)
            elif (
                message["type"] == "http.response.body"
                and start
                and start["status"] >= 400
            ):
                chunks.append(message.get("body", b""))
                if message.get("more_body"):
                    return
                request_id = next(
                    (
                        v.decode()
                        for k, v in start["headers"]
                        if k.lower() == b"x-request-id"
                    ),
                    "unavailable",
                )
                try:
                    value = json.loads(b"".join(chunks))
                    if not isinstance(value, dict):
                        value = {"detail": "request failed"}
                except (ValueError, UnicodeError):
                    value = {"detail": "request failed"}
                status = start["status"]
                value["error"] = {
                    "code": {
                        401: "unauthenticated",
                        403: "forbidden",
                        404: "not_found",
                        409: "conflict",
                        422: "invalid_request",
                        429: "rate_limited",
                        503: "unavailable",
                    }.get(status, "request_failed"),
                    "request_id": request_id,
                    "retryable": status in (429, 502, 503, 504),
                }
                body = json.dumps(value).encode()
                headers = [
                    (k, v)
                    for k, v in start["headers"]
                    if k.lower() not in (b"content-length", b"content-type")
                ]
                await send(
                    {
                        **start,
                        "headers": headers
                        + [
                            (b"content-length", str(len(body)).encode()),
                            (b"content-type", b"application/json"),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": body})
            else:
                await send(message)

        await self.app(scope, receive, wrapped)


def install_openapi(app):
    original = app.openapi

    def schema():
        document = original()
        document["info"]["version"] = "1.0.0"
        components = document.setdefault("components", {})
        components["securitySchemes"] = {
            "UserOIDC": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
            "RepositoryService": {"type": "http", "scheme": "bearer"},
            "GitHubWebhook": {
                "type": "apiKey",
                "in": "header",
                "name": "X-Hub-Signature-256",
            },
        }
        components.setdefault("schemas", {})["PublicAPIError"] = {
            "type": "object",
            "required": ["error"],
            "properties": {
                "detail": {},
                "error": {
                    "type": "object",
                    "required": ["code", "request_id", "retryable"],
                    "properties": {
                        "code": {"type": "string"},
                        "request_id": {"type": "string"},
                        "retryable": {"type": "boolean"},
                    },
                },
            },
        }
        for path, item in document["paths"].items():
            for method, operation in item.items():
                if method not in {
                    "get",
                    "post",
                    "put",
                    "patch",
                    "delete",
                } or not path.startswith("/api/v1/"):
                    continue
                if path != "/api/v1/developer/lifecycle":
                    operation["security"] = [
                        {
                            "RepositoryService"
                            if path == "/api/v1/ci/runs"
                            or path.endswith("/service-runs")
                            else "UserOIDC": []
                        }
                    ]
                if path == "/api/v1/integrations/{integration}/github/events":
                    operation["security"] = [{"GitHubWebhook": []}]
                for code in ("401", "403", "409", "429", "503"):
                    operation["responses"].setdefault(
                        code,
                        {
                            "description": "Structured API error; legacy detail is preserved",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "$ref": "#/components/schemas/PublicAPIError"
                                    }
                                }
                            },
                        },
                    )
        return document

    app.openapi = schema
