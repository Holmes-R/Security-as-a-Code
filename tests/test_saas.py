import hashlib
import hmac
import os
import unittest
import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import psycopg
from fastapi import HTTPException
from pydantic import ValidationError

from appsec import billing, saas, saas_api
from appsec.enterprise import MockTransport

DSN = os.environ.get("APPSEC_TEST_DATABASE_URL")


def plan(key="community", revision=1, **entitlements):
    base = {
        "applications": 3,
        "users": 5,
        "evaluations": 1000,
        "policy_templates": 10,
        "evidence_bytes": 1073741824,
        "frameworks": 2,
        "integrations": 1,
        "ai_requests": 0,
        "retention_days": 30,
        "enterprise_identity": False,
        "reports": 10,
        "api_requests": 100000,
        "integration_activity": 1000,
    }
    base.update(entitlements)
    return {
        "key": key,
        "revision": revision,
        "title": key.title(),
        "trial_days": 0,
        "entitlements": base,
        "price_reference": None,
    }


class PlanModelTests(unittest.TestCase):
    def test_plan_validation_is_strict_and_bounded(self):
        self.assertEqual(saas.Plan.model_validate(plan()).key, "community")
        bad = plan()
        bad["entitlements"]["users"] = 0
        with self.assertRaises(ValidationError):
            saas.Plan.model_validate(bad)
        bad = plan()
        bad["unexpected"] = True
        with self.assertRaises(ValidationError):
            saas.Plan.model_validate(bad)
        bad = plan()
        bad["key"] = "free"
        with self.assertRaises(ValidationError):
            saas.Plan.model_validate(bad)
        bad = plan()
        bad["entitlements"]["retention_days"] = 36501
        with self.assertRaises(ValidationError):
            saas.Plan.model_validate(bad)
        bad = plan()
        bad["entitlements"]["applications"] = "3"
        with self.assertRaises(ValidationError):
            saas.Plan.model_validate(bad)

    def test_plan_digest_is_stable(self):
        a = saas.Plan.model_validate(plan()).model_dump()
        b = saas.Plan.model_validate(plan()).model_dump()
        self.assertEqual(saas.plan_digest(a), saas.plan_digest(b))
        b["revision"] = 2
        self.assertNotEqual(saas.plan_digest(a), saas.plan_digest(b))


class PureLogicTests(unittest.TestCase):
    def test_writable_matrix(self):
        now = datetime(2026, 12, 1, tzinfo=UTC)
        self.assertTrue(saas.writable("active", "active", None, now))
        self.assertTrue(saas.writable("active", "trialing", now + timedelta(days=1), now))
        self.assertFalse(saas.writable("active", "trialing", now, now))
        self.assertFalse(saas.writable("active", "trialing", None, now))
        self.assertFalse(saas.writable("suspended", "active", None, now))
        self.assertFalse(saas.writable("active", "past_due", None, now))
        self.assertFalse(saas.writable("closed", "active", None, now))

    def test_period_requires_timezone(self):
        with self.assertRaises(ValueError):
            saas.period(datetime(2026, 12, 1))
        self.assertEqual(saas.period(datetime(2026, 12, 1, tzinfo=UTC)), "2026-12")

    def test_check_limit_rejects_invalid_accounting(self):
        self.assertTrue(saas.check_limit(10, 9, 1))
        self.assertFalse(saas.check_limit(10, 10, 1))
        for args in [("10", 0, 1), (10, "0", 1), (10, 0, -1)]:
            with self.assertRaises(ValueError):
                saas.check_limit(*args)

    def test_disabled_saas_is_a_noop(self):
        with patch.dict(os.environ, {"APPSEC_SAAS_ENABLED": "false"}):
            self.assertFalse(saas.enabled())
            conn = MagicMock()
            saas.ensure(conn, "org")
            saas.consume(conn, "org", "evaluations", "k")
            saas.gauge(conn, "org", "applications")
            saas.storage(conn, "org", "k", b"data")
            saas.feature(conn, "org", "ai_requests")
            conn.execute.assert_not_called()


class BillingTests(unittest.TestCase):
    def test_signature_verification(self):
        raw = b'{"id":"evt"}'
        now = datetime(2026, 12, 1, tzinfo=UTC)
        ts = int(now.timestamp())
        key = "whsec_test"
        sig = hmac.new(key.encode(), str(ts).encode() + b"." + raw, hashlib.sha256).hexdigest()
        billing.verify_signature(raw, sig, str(ts), key, now)
        with self.assertRaises(billing.BillingError):
            billing.verify_signature(raw, "bad", str(ts), key, now)
        with self.assertRaises(billing.BillingError):
            billing.verify_signature(raw, sig, str(ts - 400), key, now)
        with self.assertRaises(billing.BillingError):
            billing.verify_signature(b"x" * 70000, sig, str(ts), key, now)
        with self.assertRaises(billing.BillingError):
            billing.verify_signature(raw, sig, "not-a-number", key, now)

    def test_signed_event_and_fingerprint(self):
        raw = billing.BillingEvent(
            id="evt_1",
            subscription_id="sub_1",
            sequence=2,
            test_only=True,
            plan="professional",
            revision=1,
            status="active",
        ).model_dump_json().encode()
        now = datetime.now(UTC)
        ts = int(now.timestamp())
        key = "whsec_test"
        sig = hmac.new(key.encode(), str(ts).encode() + b"." + raw, hashlib.sha256).hexdigest()
        with patch.dict(os.environ, {"APPSEC_BILLING_WEBHOOK_SECRET": key}):
            event = billing.signed_event(
                raw, {"x-billing-signature": sig, "x-billing-timestamp": str(ts)}
            )
        self.assertEqual(event.id, "evt_1")
        self.assertEqual(billing.fingerprint(event), billing.fingerprint(event))

    def test_mock_provider_is_test_only(self):
        result = billing.MockBilling().change("org", "business", 1, "k", 3)
        self.assertTrue(result.test_only)
        self.assertEqual(result.status, "active")
        self.assertEqual(result.sequence, 3)

    def test_stripe_test_adapter_requires_test_key(self):
        transport = MockTransport({"org:k": {"subscription_id": "sub_test"}})
        gateway = billing.StripeTestBilling(
            "https://billing.example.test",
            transport_factory=lambda url, ref: transport,
        )
        with patch.dict(os.environ, {"APPSEC_BILLING_STRIPE_KEY": "sk_live_secret"}), self.assertRaises(billing.BillingError):
            gateway.change("org", "community", 1, "k", 1)
        with patch.dict(os.environ, {"APPSEC_BILLING_STRIPE_KEY": "sk_test_secret"}):
            result = gateway.change("org", "community", 1, "k", 1)
        self.assertTrue(result.test_only)
        self.assertEqual(result.subscription_id, "sub_test")

    def test_provider_selection_rejects_unknown(self):
        with patch.dict(os.environ, {"APPSEC_BILLING_PROVIDER": "mock"}):
            self.assertIsInstance(billing.provider(), billing.MockBilling)
        with patch.dict(os.environ, {"APPSEC_BILLING_PROVIDER": "real"}), self.assertRaises(billing.BillingError):
            billing.provider()


@unittest.skipUnless(DSN, "disposable PostgreSQL URL required")
class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(
            os.environ,
            {
                "APPSEC_SAAS_ENABLED": "true",
                "APPSEC_BILLING_PROVIDER": "mock",
            },
        )
        self.env.start()
        from appsec.history import connect

        self.conn = connect(DSN)
        from appsec.migrations import upgrade

        upgrade(self.conn)
        self.conn.commit()
        self.org = str(uuid.uuid4())
        self.user = "user-" + uuid.uuid4().hex[:12]
        self.admin = "admin-" + uuid.uuid4().hex[:12]
        self.conn.execute("INSERT INTO organizations VALUES (%s,%s)", (self.org, "Synthetic"))
        self.conn.execute(
            "INSERT INTO memberships VALUES (%s,%s,'organization_admin')",
            (self.org, self.user),
        )
        self.conn.execute(
            "INSERT INTO platform_administrators VALUES (%s) ON CONFLICT DO NOTHING",
            (self.admin,),
        )
        self.conn.commit()
        saas_api.enroll(
            self.org, saas_api.Workspace(name="default"), user=self.admin, conn=self.conn
        )
        self.conn.commit()

    def tearDown(self):
        self.conn.close()
        self.env.stop()

    def test_signup_is_idempotent_and_guards_duplicates(self):
        subject = "signup-" + uuid.uuid4().hex[:12]
        body = saas_api.Signup(name="Acme Co", workspace="primary", plan="professional")
        first = saas_api.signup(
            body, user=subject, conn=self.conn, idempotency_key="key-1"
        )
        self.assertFalse(first["duplicate"])
        again = saas_api.signup(
            body, user=subject, conn=self.conn, idempotency_key="key-1"
        )
        self.assertTrue(again["duplicate"])
        self.assertEqual(first["organization_id"], again["organization_id"])
        with self.assertRaises(HTTPException) as conflict:
            saas_api.signup(
                saas_api.Signup(name="Other", workspace="x", plan="community"),
                user=subject,
                conn=self.conn,
                idempotency_key="key-1",
            )
        self.assertEqual(conflict.exception.status_code, 409)
        with self.assertRaises(HTTPException):
            saas_api.signup(
                body, user=subject, conn=self.conn, idempotency_key="key-2"
            )

    def test_usage_idempotency_quota_and_immutability(self):
        saas.consume(self.conn, self.org, "evaluations", "e1", 2)
        saas.consume(self.conn, self.org, "evaluations", "e1", 2)
        self.conn.commit()
        self.assertEqual(
            saas.usage(self.conn, self.org, "evaluations", saas.period(saas.instant())), 2
        )
        with self.assertRaises(HTTPException) as conflict:
            saas.consume(self.conn, self.org, "evaluations", "e1", 3)
        self.assertEqual(conflict.exception.status_code, 409)
        saas.consume(self.conn, self.org, "evaluations", "e2", 998)
        with self.assertRaises(HTTPException) as quota:
            saas.consume(self.conn, self.org, "evaluations", "e3", 1)
        self.assertEqual(quota.exception.status_code, 429)
        self.conn.commit()
        with self.assertRaises(psycopg.Error), self.conn.transaction():
            self.conn.execute("DELETE FROM saas_usage WHERE org_id=%s", (self.org,))
        self.conn.rollback()

    def test_subscription_change_and_webhook_idempotency(self):
        result = saas_api.subscription(
            self.org,
            saas_api.SubscriptionChange(plan="business"),
            user=self.user,
            conn=self.conn,
            idempotency_key="sub-1",
        )
        self.conn.commit()
        self.assertTrue(result["test_only"])
        self.assertEqual(result["plan"], "business")
        again = saas_api.subscription(
            self.org,
            saas_api.SubscriptionChange(plan="business"),
            user=self.user,
            conn=self.conn,
            idempotency_key="sub-1",
        )
        self.assertEqual(result, again)
        with self.assertRaises(HTTPException) as conflict:
            saas_api.subscription(
                self.org,
                saas_api.SubscriptionChange(plan="professional"),
                user=self.user,
                conn=self.conn,
                idempotency_key="sub-1",
            )
        self.assertEqual(conflict.exception.status_code, 409)

        event = billing.BillingEvent(
            id="evt_" + uuid.uuid4().hex,
            subscription_id=result["subscription_id"],
            sequence=result["sequence"] + 1,
            test_only=True,
            plan="enterprise",
            revision=1,
            status="past_due",
            invoice_id="in_" + uuid.uuid4().hex,
            invoice_status="open",
            amount_minor=4900,
            currency="USD",
        )
        applied = saas_api.apply_event(self.conn, event)
        self.assertTrue(applied["applied"])
        duplicate = saas_api.apply_event(self.conn, event)
        self.assertTrue(duplicate["duplicate"])
        self.conn.commit()
        row = self.conn.execute(
            "SELECT payment_status,plan_key FROM saas_tenants WHERE org_id=%s", (self.org,)
        ).fetchone()
        self.assertEqual(row, ("past_due", "enterprise"))
        with self.assertRaises(HTTPException):
            saas.ensure(self.conn, self.org)
        stale = event.model_copy(update={"id": "evt_" + uuid.uuid4().hex, "sequence": event.sequence - 5})
        self.assertFalse(saas_api.apply_event(self.conn, stale)["applied"])
        self.conn.commit()

    def test_lifecycle_export_support_and_platform_views(self):
        profile = saas_api.profile(self.org, user=self.user, conn=self.conn)
        self.assertEqual(profile["plan"], "community")
        self.assertIn("onboarding", profile)
        self.assertFalse(profile["onboarding"]["application_registered"])
        usage = saas_api.usage(self.org, period=None, user=self.user, conn=self.conn)
        self.assertIn("counters", usage)
        exported = saas_api.export(
            self.org, section="memberships", offset=0, user=self.user, conn=self.conn
        )
        self.assertEqual(exported["section"], "memberships")
        case = saas_api.support(
            self.org,
            saas_api.SupportCase(category="billing", message="Synthetic question"),
            user=self.user,
            conn=self.conn,
        )
        self.assertFalse(case["external_communication"])
        saas_api.case_review(
            case["id"],
            saas_api.CaseReview(status="closed", response="Synthetic reply"),
            user=self.admin,
            conn=self.conn,
        )
        incident = saas_api.incident(
            saas_api.Incident(title="Synthetic", status="investigating"),
            user=self.admin,
            conn=self.conn,
        )
        self.assertIn("id", incident)
        detail = saas_api.platform_tenant(self.org, user=self.admin, conn=self.conn)
        self.assertIn("usage", detail)
        self.assertEqual(detail["support_open"], 0)
        aggregate = saas_api.platform_usage(period=None, user=self.admin, conn=self.conn)
        self.assertIn("metrics", aggregate)
        self.assertTrue(saas_api.platform_jobs(offset=0, user=self.admin, conn=self.conn)["items"] == [])
        self.conn.commit()

        with self.assertRaises(HTTPException) as required:
            saas_api.lifecycle(
                self.org,
                saas_api.TenantAction(lifecycle="closed", reason="synthetic"),
                user=self.admin,
                conn=self.conn,
            )
        self.assertEqual(required.exception.status_code, 409)
        saas_api.closure(self.org, user=self.user, conn=self.conn)
        self.conn.commit()
        saas_api.lifecycle(
            self.org,
            saas_api.TenantAction(lifecycle="closed", reason="synthetic"),
            user=self.admin,
            conn=self.conn,
        )
        self.conn.commit()
        self.assertEqual(saas.tenant(self.conn, self.org)[0], "closed")
        with self.assertRaises(HTTPException):
            saas.ensure(self.conn, self.org)

    def test_settings_and_workspace_respect_entitlements(self):
        with self.assertRaises(HTTPException) as over:
            saas_api.settings(
                self.org,
                saas_api.TenantSettings(
                    display_name="Synthetic", retention_days=60, support_contact=""
                ),
                user=self.user,
                conn=self.conn,
            )
        self.assertEqual(over.exception.status_code, 422)
        saved = saas_api.settings(
            self.org,
            saas_api.TenantSettings(
                display_name="Synthetic Renamed", retention_days=30, support_contact="help@example.test"
            ),
            user=self.user,
            conn=self.conn,
        )
        self.assertEqual(saved["retention_days"], 30)
        workspace = saas_api.workspace(
            self.org, saas_api.Workspace(name="second"), user=self.user, conn=self.conn
        )
        self.assertEqual(workspace["authorization_scope"], "organization")
        self.conn.commit()

    def test_expired_trial_is_read_only(self):
        self.conn.execute(
            "UPDATE saas_tenants SET payment_status='trialing',trial_end=now()-interval '1 day' WHERE org_id=%s",
            (self.org,),
        )
        self.conn.commit()
        with self.assertRaises(HTTPException) as blocked:
            saas.ensure(self.conn, self.org)
        self.assertEqual(blocked.exception.status_code, 403)
        # Reads remain available to the customer administrator.
        self.assertEqual(
            saas_api.profile(self.org, user=self.user, conn=self.conn)["payment_status"],
            "trialing",
        )


class ContractTests(unittest.TestCase):
    def test_public_capability_and_openapi_routes(self):
        from fastapi.testclient import TestClient

        from appsec.hosted import app

        with patch.dict(os.environ, {"APPSEC_SAAS_ENABLED": "false"}):
            client = TestClient(app)
            response = client.get("/api/v1/saas/plans")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(), {"enabled": False, "billing": "test-only", "api_version": 1}
        )
        paths = {route.path for route in app.routes}
        for path in [
            "/api/v1/saas/signup",
            "/api/v1/saas/orgs/{org}",
            "/api/v1/saas/orgs/{org}/usage",
            "/api/v1/saas/orgs/{org}/subscription",
            "/api/v1/saas/billing/webhook",
            "/api/v1/saas/platform",
            "/api/v1/saas/platform/tenants/{org}",
            "/api/v1/saas/platform/usage",
            "/api/v1/saas/platform/jobs",
            "/api/v1/saas/platform/plans",
        ]:
            self.assertIn(path, paths)

    def test_request_models_reject_invalid_input(self):
        with self.assertRaises(ValidationError):
            saas_api.Signup(name="bad$name")
        with self.assertRaises(ValidationError):
            saas_api.Signup(name="Ok", workspace="bad space")
        with self.assertRaises(ValidationError):
            saas_api.SubscriptionChange(plan="free")
        with self.assertRaises(ValidationError):
            saas_api.TenantSettings(display_name="Ok", retention_days=0)
        with self.assertRaises(ValidationError):
            saas_api.Workspace(name="a/b")
        with self.assertRaises(ValidationError):
            billing.BillingEvent(
                id="evt", subscription_id="sub", sequence=0, test_only=True,
                plan="community", revision=1, status="active",
            )

    def test_disabled_saas_rejects_signup_without_database_access(self):
        from fastapi.testclient import TestClient

        from appsec import administration_api
        from appsec.hosted import app

        with patch.dict(os.environ, {"APPSEC_SAAS_ENABLED": "false"}):
            app.dependency_overrides[administration_api.identity] = lambda: "synthetic"
            app.dependency_overrides[administration_api.database] = lambda: MagicMock()
            try:
                client = TestClient(app)
                response = client.post(
                    "/api/v1/saas/signup",
                    json={"name": "Acme", "workspace": "default", "plan": "community"},
                    headers={"Idempotency-Key": "k"},
                )
            finally:
                app.dependency_overrides.clear()
        self.assertEqual(response.status_code, 409)


if __name__ == "__main__":
    unittest.main()
