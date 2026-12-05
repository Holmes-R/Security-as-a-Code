import json
import os
import unittest
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi import HTTPException
from pydantic import ValidationError

from appsec import cloud, cloud_api
from appsec.core import canonical, digest

ROOT = Path(__file__).resolve().parents[1]
AT = datetime(2026, 12, 5, 12, tzinfo=UTC)
ORG = "20000000-0000-0000-0000-000000000001"
ACCOUNT = "20000000-0000-0000-0000-000000000002"


def snapshot(provider="aws"):
    return cloud.Snapshot.model_validate_json(
        (ROOT / f"examples/cloud/{provider}.json").read_bytes()
    )


def policy():
    return cloud.Policy.model_validate_json(
        (ROOT / "examples/cloud/policy.json").read_bytes()
    )


def changed(s, **fields):
    body = s.model_dump(mode="json", exclude={"integrity"})
    body.update(fields)
    return cloud.seal(body)


class CloudTests(unittest.TestCase):
    def test_four_provider_fixtures_and_repeatable_history(self):
        for provider in ("aws", "azure", "gcp", "kubernetes"):
            with self.subTest(provider=provider):
                s = snapshot(provider)
                p = policy()
                first = cloud.evaluate(s, p, AT)
                self.assertEqual(first["outcome"], "satisfied")
                self.assertEqual(first["coverage"]["denominator"], 10)
                self.assertEqual(first, cloud.evaluate(s, p, AT))
                p.requirements["retention"].days = 1000
                self.assertEqual(cloud.evaluate(s, p, AT)["outcome"], "unsatisfied")
                self.assertEqual(first, cloud.evaluate(s, policy(), AT))

    def test_digest_rejects_tampering_and_unknown_fields(self):
        s = snapshot().model_dump(mode="json")
        s["resources"][0]["facts"]["encrypted"] = False
        with self.assertRaises(ValidationError):
            cloud.Snapshot.model_validate_json(canonical(s))
        s = snapshot().model_dump(mode="json")
        s["resources"][0]["facts"]["secret"] = "SYNTHETIC_MATCH"
        with self.assertRaises(ValidationError):
            cloud.Snapshot.model_validate_json(canonical(s))

    def test_expiry_boundary_and_partial_unknown(self):
        s = snapshot()
        p = policy()
        self.assertEqual(
            cloud.evaluate(s, p, s.expires_at - timedelta(microseconds=1))["outcome"],
            "satisfied",
        )
        self.assertEqual(
            cloud.evaluate(s, p, s.expires_at)["coverage"]["counts"]["unknown"], 10
        )
        for status in ("partial", "unavailable"):
            value = changed(
                s,
                status=status,
                full_inventory=False,
                resources=[]
                if status == "unavailable"
                else s.model_dump(mode="json")["resources"],
            )
            self.assertEqual(cloud.evaluate(value, p, AT)["outcome"], "unknown")
        empty = changed(s, resources=[])
        self.assertEqual(cloud.evaluate(empty, p, AT)["outcome"], "unknown")

    def test_provider_report_is_bound_to_requirements(self):
        s = snapshot()
        resources = [
            {
                "reference": "report/resource",
                "facts": {},
                "assessments": {"retention": "pass"},
            }
        ]
        p = cloud.Policy(
            version=1,
            policy_id="retention",
            revision=1,
            requirements={"retention": {"days": 90}},
        )
        unbound = changed(s, source="provider_report", resources=resources)
        self.assertEqual(cloud.evaluate(unbound, p, AT)["outcome"], "unknown")
        bound = changed(
            unbound,
            assessment_policy_digest=digest(canonical(p.model_dump(mode="json"))),
        )
        result = cloud.evaluate(bound, p, AT)
        self.assertEqual(result["outcome"], "satisfied")
        self.assertEqual(result["results"][0]["basis"], "provider_assessment")
        p.requirements["retention"].days = 100
        self.assertEqual(cloud.evaluate(bound, p, AT)["outcome"], "unknown")

    def test_drift_and_uncertain_causes(self):
        s = snapshot()
        p = policy()
        resources = s.model_dump(mode="json")["resources"]
        resources[0]["facts"]["owner"] = "different-team"
        after = changed(s, resources=resources)
        self.assertEqual(
            cloud.compare(s, after, p, p, AT)["changes"][0]["kind"], "ownership_changed"
        )
        newer = policy()
        newer.revision = 2
        self.assertTrue(cloud.compare(s, after, p, newer, AT)["cause_uncertain"])
        self.assertEqual(
            cloud.compare(s, s, p, newer, AT)["changes"],
            [{"kind": "policy_changed", "resource": None}],
        )
        retired = changed(s, resources=[])
        self.assertIn(
            "resource_retired",
            [c["kind"] for c in cloud.compare(s, retired, p, p, AT)["changes"]],
        )
        unavailable = changed(
            s, status="unavailable", resources=[], full_inventory=False
        )
        self.assertEqual(
            cloud.compare(s, unavailable, p, p, AT)["changes"],
            [{"kind": "collection_unavailable", "resource": None}],
        )
        self.assertIn(
            "evidence_expired",
            [c["kind"] for c in cloud.compare(s, s, p, p, s.expires_at)["changes"]],
        )
        with self.assertRaises(ValueError):
            cloud.compare(s, changed(s, account="another"), p, p, AT)

    def test_iac_association_and_categories(self):
        s = snapshot()
        iac = {
            "tool": "terraform",
            "repository_id": ORG,
            "application_id": ACCOUNT,
            "commit": "a" * 40,
            "environment": "production",
        }
        for tool in ("terraform", "kubernetes", "cloudformation", "helm"):
            value = changed(s, iac={**iac, "tool": tool})
            self.assertEqual(value.iac.commit, "a" * 40)
        with self.assertRaises(ValidationError):
            changed(s, iac={**iac, "environment": "development"})
        with self.assertRaises(ValidationError):
            cloud.Policy(
                version=1,
                policy_id="bad",
                revision=1,
                requirements={"encryption": {"days": 1}},
            )

    def test_account_isolation_denies_before_loading_records(self):
        conn = MagicMock()
        conn.execute.return_value.fetchone.return_value = None
        with (
            patch("appsec.cloud_api.access"),
            self.assertRaises(HTTPException) as caught,
        ):
            cloud_api.account_row(conn, "user", ORG, ACCOUNT)
        self.assertEqual(caught.exception.status_code, 404)
        with (
            patch("appsec.cloud_api.access", side_effect=HTTPException(403)),
            self.assertRaises(HTTPException),
        ):
            cloud_api.report(ORG, ACCOUNT, ORG, user="user", conn=conn)

    def test_wrong_account_and_duplicate_conflict(self):
        conn = MagicMock()
        s = snapshot()
        row = (
            "aws",
            "wrong",
            "production",
            {"categories": s.categories, "freshness_hours": 24},
            None,
        )
        with (
            patch("appsec.cloud_api.account_row", return_value=row),
            self.assertRaises(HTTPException),
        ):
            cloud_api.ingest(ORG, ACCOUNT, s, user="manager", conn=conn)
        row = (
            "aws",
            s.account,
            s.environment,
            {"categories": s.categories, "freshness_hours": 24},
            None,
        )
        conn.execute.return_value.fetchone.return_value = (ORG, s.integrity)
        with (
            patch("appsec.cloud_api.account_row", return_value=row),
            patch("appsec.cloud.now", return_value=AT),
        ):
            self.assertTrue(
                cloud_api.ingest(ORG, ACCOUNT, s, user="manager", conn=conn)[
                    "duplicate"
                ]
            )
            conn.execute.return_value.fetchone.return_value = (ORG, "0" * 64)
            with self.assertRaises(HTTPException) as caught:
                cloud_api.ingest(ORG, ACCOUNT, s, user="manager", conn=conn)
            self.assertEqual(caught.exception.status_code, 409)

    def test_import_dates_and_api_error_redaction_contract(self):
        import asyncio

        from fastapi.exceptions import RequestValidationError

        from appsec.hosted import app, bad_request

        s = snapshot()
        self.assertEqual(cloud.Snapshot.model_validate(s.model_dump(mode="json")), s)
        self.assertIn(
            "/api/v1/orgs/{org}/cloud/accounts/{account}/snapshots",
            app.openapi()["paths"],
        )
        response = asyncio.run(
            bad_request(None, RequestValidationError([{"input": "SYNTHETIC_MATCH"}]))
        )
        self.assertEqual(response.status_code, 422)
        self.assertNotIn(b"SYNTHETIC_MATCH", response.body)

    def test_verification_requires_new_matching_passing_evidence(self):
        resources = snapshot().model_dump(mode="json")["resources"]
        resources[0]["facts"]["encrypted"] = False
        original = changed(snapshot(), resources=resources)
        original_result = cloud.evaluate(original, policy(), AT)
        fresh = changed(
            snapshot(), collected_at="2026-12-05T13:00:00Z", snapshot_id="verified"
        )
        at = AT + timedelta(hours=2)
        for candidate, expected in [
            (fresh, True),
            (original, False),
            (changed(fresh, scope="different-scope"), False),
            (changed(fresh, status="partial", full_inventory=False), False),
        ]:
            with self.subTest(
                expected=expected, scope=candidate.scope, status=candidate.status
            ):
                conn = MagicMock()
                conn.execute.return_value.fetchone.side_effect = [
                    ("approved", ORG, "synthetic/resource-1", "encryption", AT),
                    (candidate.model_dump(mode="json"),),
                    (original.model_dump(mode="json"),),
                ]
                after = cloud.evaluate(candidate, policy(), at)
                with (
                    patch("appsec.cloud_api.account_row"),
                    patch(
                        "appsec.cloud_api.load", side_effect=[original_result, after]
                    ),
                    patch("appsec.cloud.now", return_value=at),
                    patch("appsec.cloud_api.record"),
                ):
                    response = cloud_api.verify(
                        ORG,
                        ACCOUNT,
                        ORG,
                        cloud_api.CloudBaseline(evaluation_id=ORG),
                        user="reviewer",
                        conn=conn,
                    )
                self.assertEqual(response["closed"], expected)
                updates = [
                    c
                    for c in conn.execute.call_args_list
                    if "UPDATE cloud_changes" in c.args[0]
                ]
                self.assertEqual(bool(updates), expected)

    def test_report_and_review_are_independently_authorized(self):
        conn = MagicMock()
        result = cloud.evaluate(snapshot(), policy(), AT)
        with (
            patch("appsec.cloud_api.account_row"),
            patch("appsec.cloud_api.load", return_value=result),
        ):
            output = cloud_api.report(
                ORG, ACCOUNT, ORG, format="csv", user="auditor", conn=conn
            )
            self.assertIn(b"configuration", output.body)
            self.assertIn(b"evidence_ref", output.body)
        conn.execute.return_value.fetchone.return_value = ("requester", "pending")
        with patch("appsec.cloud_api.account_row"), self.assertRaises(HTTPException):
            cloud_api.review(
                ORG,
                ACCOUNT,
                ORG,
                cloud_api.CloudReview(approve=True),
                user="requester",
                conn=conn,
            )

    def test_provider_mock_and_outage_never_contact_cloud(self):
        s = snapshot()
        conn = MagicMock()
        row = (
            "aws",
            s.account,
            s.environment,
            {"categories": s.categories, "freshness_hours": 24},
            "mock",
        )
        with (
            patch("appsec.cloud_api.account_row", return_value=row),
            patch(
                "appsec.cloud_api.configured",
                return_value={
                    "mode": "mock",
                    "fixture": str(ROOT / "examples/cloud/aws.json"),
                },
            ),
            patch("appsec.cloud_api.ingest", return_value={"id": "mock"}) as imported,
        ):
            self.assertEqual(
                cloud_api.collect(ORG, ACCOUNT, user="manager", conn=conn),
                {"id": "mock"},
            )
            self.assertEqual(imported.call_args.args[2].status, "complete")
        with (
            patch("appsec.cloud_api.account_row", return_value=row),
            patch(
                "appsec.cloud_api.configured",
                return_value={"mode": "mock", "fixture": "/nonexistent/cloud.json"},
            ),
            patch("appsec.cloud_api.ingest") as imported,
        ):
            cloud_api.collect(ORG, ACCOUNT, user="manager", conn=conn)
            self.assertEqual(imported.call_args.args[2].status, "unavailable")

    def test_schema_matches_published_contract(self):
        for model, name in ((cloud.Snapshot, "evidence"), (cloud.Policy, "policy")):
            self.assertEqual(
                json.loads((ROOT / f"appsec/cloud-{name}-v1.schema.json").read_text()),
                model.model_json_schema(),
            )


@unittest.skipUnless(
    os.environ.get("APPSEC_TEST_DATABASE_URL"), "disposable PostgreSQL required"
)
class CloudDatabaseTests(unittest.TestCase):
    def test_import_evaluate_review_history_and_isolation(self):
        import psycopg

        from appsec.migrations import upgrade

        with psycopg.connect(os.environ["APPSEC_TEST_DATABASE_URL"]) as conn:
            upgrade(conn)
            org = str(uuid.uuid4())
            conn.execute("INSERT INTO organizations VALUES (%s,'Cloud test')", (org,))
            for actor, role in (
                ("author", "manager"),
                ("reviewer", "approver"),
                ("developer", "developer"),
                ("auditor", "auditor"),
            ):
                conn.execute(
                    "INSERT INTO memberships VALUES (%s,%s,%s)", (org, actor, role)
                )
            s = snapshot()
            registered = cloud_api.register(
                org,
                cloud_api.CloudAccount(
                    provider="aws",
                    account=s.account,
                    owner="team",
                    environment="production",
                    region="region-approved",
                    categories=s.categories,
                ),
                user="author",
                conn=conn,
            )
            account = registered["id"]
            with patch("appsec.cloud.now", return_value=AT):
                imported = cloud_api.ingest(org, account, s, user="author", conn=conn)
                self.assertTrue(
                    cloud_api.ingest(org, account, s, user="author", conn=conn)[
                        "duplicate"
                    ]
                )
                saved = cloud_api.policy(
                    org, account, policy(), user="author", conn=conn
                )
                result = cloud_api.evaluate(
                    org,
                    account,
                    cloud_api.CloudEvaluation(
                        snapshot_id=imported["id"], policy_id=saved["id"]
                    ),
                    user="developer",
                    conn=conn,
                )
                self.assertEqual(result["outcome"], "satisfied")
                cloud_api.baseline(
                    org,
                    account,
                    cloud_api.CloudBaseline(evaluation_id=result["id"]),
                    user="reviewer",
                    conn=conn,
                )
            self.assertEqual(
                cloud_api.report(org, account, result["id"], user="auditor", conn=conn)[
                    "outcome"
                ],
                "satisfied",
            )
            with self.assertRaises(HTTPException):
                cloud_api.report(org, account, result["id"], user="outsider", conn=conn)
            with self.assertRaises(psycopg.Error), conn.transaction():
                conn.execute(
                    "DELETE FROM cloud_snapshots WHERE id=%s", (imported["id"],)
                )
            conn.rollback()
