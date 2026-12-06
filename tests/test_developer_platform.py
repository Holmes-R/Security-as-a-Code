import asyncio
import json
import os
import subprocess
import sys
import unittest
import uuid
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi import HTTPException
from pydantic import ValidationError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk/python"))
from appsec_sdk import APIError, Client, Response

from appsec import developer_api as api
from appsec import plugin_api, plugins
from appsec.core import canonical
from appsec.public_contract import PublicContract

ORG = "20000000-0000-0000-0000-000000000001"
ID = "20000000-0000-0000-0000-000000000002"


def sample(kind="notification"):
    return plugins.PluginManifest.model_validate_json(
        (ROOT / f"examples/plugins/{kind}.json").read_bytes()
    )


class DeveloperTests(unittest.TestCase):
    def test_sdk_retry_timeout_and_structured_error(self):
        responses = [
            Response(503, {"retry-after": "0"}, {"error": {"code": "unavailable"}}),
            Response(200, {}, {"items": [], "next_offset": None, "limit": 50}),
        ]
        sender = MagicMock(side_effect=responses)
        sleep = MagicMock()
        client = Client("http://localhost:4180", "synthetic", send=sender, sleep=sleep)
        self.assertEqual(client.organizations()["items"], [])
        self.assertEqual(sender.call_count, 2)
        self.assertEqual(sender.call_args.args[2]["Authorization"], "Bearer synthetic")
        self.assertEqual(sender.call_args.args[4], 15)
        with self.assertRaises(ValueError):
            Client("https://secret:password@example.test")
        sender = MagicMock(
            return_value=Response(
                403,
                {},
                {
                    "detail": "PRIVATE",
                    "error": {"code": "forbidden", "request_id": "trace"},
                },
            )
        )
        with self.assertRaises(APIError) as caught:
            Client("http://localhost", send=sender).organizations()
        self.assertEqual(caught.exception.request_id, "trace")
        self.assertNotIn("PRIVATE", str(caught.exception))

    def test_sdk_never_retries_unprotected_writes(self):
        sender = MagicMock(return_value=Response(503, {}, {}))
        with self.assertRaises(APIError):
            Client(
                "http://localhost", send=sender, sleep=lambda _: None
            ).review_remediation("repo", "prod", "plan", "digest", True)
        self.assertEqual(sender.call_count, 1)
        sender.reset_mock()
        with self.assertRaises(APIError):
            Client(
                "http://localhost", send=sender, sleep=lambda _: None
            ).create_policy_draft("org", "source", key="unique")
        self.assertEqual(sender.call_count, 3)

    def test_sdk_calls_hosted_facade_contract(self):
        # In-process handler contract, not a claim of a running HTTP/DB deployment.
        from urllib.parse import parse_qs, urlparse

        conn = MagicMock()
        conn.execute.return_value.fetchall.return_value = [
            (ORG, "Synthetic", "auditor")
        ]
        with patch("appsec.iam.platform_admin", return_value=False):

            def send(method, url, headers, body, timeout):
                parsed = urlparse(url)
                self.assertEqual(parsed.path, "/api/v1/developer/organizations")
                query = parse_qs(parsed.query)
                page = api.organizations(
                    int(query["offset"][0]),
                    int(query["limit"][0]),
                    user="auditor",
                    conn=conn,
                )
                return Response(200, {}, page.model_dump())

            page = Client("http://localhost", send=send).organizations()
        self.assertEqual(page["items"][0]["id"], ORG)

    def test_sdk_pagination_rejects_nonadvancing_cursor(self):
        sender = MagicMock(
            return_value=Response(200, {}, {"items": [], "next_offset": 0, "limit": 50})
        )
        with self.assertRaises(APIError):
            list(Client("http://localhost", send=sender).iter_applications(ORG))

    def test_idempotent_commands_reauthorize_and_reject_conflicts(self):
        body = api.DeveloperPolicyDraft(
            operation="policy_draft", payload={"source": "version: 3"}
        )
        from appsec.core import digest

        sha = digest(canonical(body.model_dump()))
        conn = MagicMock()
        conn.execute.return_value.fetchone.return_value = (sha, {"id": ID})
        with patch("appsec.developer_api.access") as auth:
            self.assertEqual(
                api.command(
                    ORG, body, user="developer", conn=conn, idempotency_key="retry"
                ),
                {"id": ID},
            )
            auth.assert_called_once_with(conn, "developer", ORG, "request")
        conn.execute.return_value.fetchone.return_value = ("different", {})
        with (
            patch("appsec.developer_api.access"),
            self.assertRaises(HTTPException) as caught,
        ):
            api.command(ORG, body, user="developer", conn=conn, idempotency_key="retry")
        self.assertEqual(caught.exception.status_code, 409)
        with (
            patch("appsec.developer_api.access", side_effect=HTTPException(403)),
            self.assertRaises(HTTPException),
        ):
            api.command(ORG, body, user="developer", conn=conn, idempotency_key="retry")

    def test_errors_preserve_detail_and_correlation(self):
        sent = []

        async def endpoint(scope, receive, send):
            await send(
                {
                    "type": "http.response.start",
                    "status": 403,
                    "headers": [(b"x-request-id", b"trace")],
                }
            )
            await send(
                {
                    "type": "http.response.body",
                    "body": b'{"detail":"organization permission required"}',
                }
            )

        async def send(message):
            sent.append(message)

        asyncio.run(
            PublicContract(endpoint)(
                {"type": "http", "path": "/api/v1/test"}, None, send
            )
        )
        output = json.loads(sent[-1]["body"])
        self.assertEqual(output["error"]["request_id"], "trace")
        self.assertEqual(output["detail"], "organization permission required")
        self.assertIn((b"api-version", b"1"), sent[0]["headers"])

    def test_every_sample_plugin_and_boundaries(self):
        for file in sorted((ROOT / "examples/plugins").glob("*.json")):
            manifest = plugins.PluginManifest.model_validate_json(file.read_bytes())
            payload = (
                json.loads((ROOT / "examples/cloud/aws.json").read_bytes())
                if manifest.kind == "evidence_importer"
                else {"rows": [{"control": "django.hsts", "decision": "unknown"}]}
                if manifest.kind == "report_exporter"
                else {"event": "evaluation.failed", "reference": "synthetic"}
                if manifest.kind == "notification"
                else {}
            )
            self.assertTrue(plugins.execute(manifest, {}, payload))
        manifest = sample().model_dump()
        manifest["required_capabilities"] = ["cloud:write"]
        with self.assertRaises(ValidationError):
            plugins.PluginManifest.model_validate(manifest)
        manifest = sample().model_dump()
        manifest["description"] = "tampered"
        with self.assertRaises(ValidationError):
            plugins.PluginManifest.model_validate(manifest)
        manifest = sample().model_dump()
        manifest["compatibility"] = "appsec-plugin/2"
        with self.assertRaises(ValidationError):
            plugins.PluginManifest.model_validate(manifest)
        with self.assertRaises(ValueError):
            plugins.execute(
                sample(),
                {"token": "PRIVATE"},
                {"event": "evaluation.failed", "reference": "synthetic"},
            )
        with self.assertRaises(ValueError):
            plugins.execute(
                sample("report_exporter"),
                {},
                {
                    "rows": [
                        {
                            "control": "django.hsts",
                            "decision": "unknown",
                            "match": "PRIVATE",
                        }
                    ]
                },
            )

    def test_plugin_disabled_and_self_approval_denied(self):
        conn = MagicMock()
        manifest = sample()
        with (
            patch("appsec.plugin_api.scope", return_value=ORG),
            patch(
                "appsec.plugin_api.load",
                return_value=(manifest.model_dump(), "pending", False, "author", None),
            ),
        ):
            with self.assertRaises(HTTPException):
                plugin_api.invoke(
                    ORG, ID, plugin_api.PluginInvocation(), user="developer", conn=conn
                )
            with self.assertRaises(HTTPException) as caught:
                plugin_api.review(
                    ORG,
                    ID,
                    plugin_api.PluginReview(
                        digest=manifest.integrity, approve=True, comment="reviewed"
                    ),
                    user="author",
                    conn=conn,
                )
            self.assertEqual(caught.exception.status_code, 403)
            with self.assertRaises(HTTPException):
                plugin_api.state(
                    ORG,
                    ID,
                    plugin_api.PluginState(enabled=True),
                    user="manager",
                    conn=conn,
                )
        with (
            patch("appsec.plugin_api.scope", side_effect=HTTPException(403)),
            self.assertRaises(HTTPException),
        ):
            plugin_api.detail(ORG, ID, user="other-org", conn=conn)

    def test_openapi_export_keeps_legacy_contracts_and_current_schemas(self):
        from appsec.hosted import app

        schema = app.openapi()
        self.assertFalse(
            schema["components"]["schemas"]["Change"]["additionalProperties"]
        )
        self.assertIn("/api/v1/ci/runs", schema["paths"])
        self.assertEqual(
            json.loads((ROOT / "docs/developer/openapi.json").read_bytes()), schema
        )

    def test_extension_cli_integration(self):
        # Actual CLI, synthetic policy, no VS Code host or network.
        with __import__("tempfile").TemporaryDirectory() as directory:
            file = Path(directory) / "appsec.yaml"
            file.write_text(
                __import__("yaml").safe_dump(sample("policy_template").payload)
            )
            output = subprocess.run(
                [str(ROOT / ".venv/bin/appsec"), "policy", "validate", str(file)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(output.returncode, 0, output.stderr)


@unittest.skipUnless(
    os.environ.get("APPSEC_TEST_DATABASE_URL"), "disposable PostgreSQL required"
)
class DeveloperDatabaseTests(unittest.TestCase):
    def test_plugin_lifecycle_and_idempotency(self):
        import psycopg

        from appsec.migrations import upgrade

        with psycopg.connect(os.environ["APPSEC_TEST_DATABASE_URL"]) as conn:
            upgrade(conn)
            org = str(uuid.uuid4())
            conn.execute(
                "INSERT INTO organizations VALUES (%s,'Plugin synthetic')", (org,)
            )
            for actor, role in (
                ("author", "manager"),
                ("reviewer", "approver"),
                ("developer", "developer"),
            ):
                conn.execute(
                    "INSERT INTO memberships VALUES (%s,%s,%s)", (org, actor, role)
                )
            created = plugin_api.register(org, sample(), user="author", conn=conn)
            plugin = created["id"]
            with self.assertRaises(HTTPException):
                plugin_api.invoke(
                    org,
                    plugin,
                    plugin_api.PluginInvocation(),
                    user="developer",
                    conn=conn,
                )
            plugin_api.review(
                org,
                plugin,
                plugin_api.PluginReview(
                    digest=sample().integrity,
                    approve=True,
                    comment="Exact digest reviewed",
                ),
                user="reviewer",
                conn=conn,
            )
            plugin_api.state(
                org,
                plugin,
                plugin_api.PluginState(enabled=True),
                user="author",
                conn=conn,
            )
            result = plugin_api.invoke(
                org,
                plugin,
                plugin_api.PluginInvocation(
                    payload={"event": "evaluation.failed", "reference": "synthetic"}
                ),
                user="developer",
                conn=conn,
            )
            self.assertFalse(result["result"]["delivered_externally"])
            plugin_api.state(
                org,
                plugin,
                plugin_api.PluginState(enabled=False, deprecate=True),
                user="author",
                conn=conn,
            )
            with self.assertRaises(HTTPException):
                plugin_api.state(
                    org,
                    plugin,
                    plugin_api.PluginState(enabled=True),
                    user="author",
                    conn=conn,
                )
            body = api.DeveloperApplicationCommand(
                operation="application_register",
                payload={"name": "test", "repository": "synthetic/" + org},
            )
            first = api.command(
                org, body, user="author", conn=conn, idempotency_key="one"
            )
            self.assertEqual(
                first,
                api.command(org, body, user="author", conn=conn, idempotency_key="one"),
            )
            self.assertEqual(
                conn.execute(
                    "SELECT count(*) FROM applications WHERE org_id=%s", (org,)
                ).fetchone()[0],
                1,
            )
            conn.rollback()
