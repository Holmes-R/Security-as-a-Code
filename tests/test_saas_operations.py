"""Product-boundary metering; database cases require an isolated PostgreSQL."""
import os
import unittest
import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

from fastapi import HTTPException

from appsec import audit, hosted, saas


class BoundaryTests(unittest.TestCase):
    def test_disabled_layer_performs_no_database_work(self):
        conn = MagicMock()
        with patch.dict(os.environ, {"APPSEC_SAAS_ENABLED": "false"}):
            saas.ensure(conn, "org")
            saas.repository_guard(conn, "repo")
            saas.attachment(conn, "org", b"synthetic")
            saas.retention(conn, "org", datetime.now(UTC), datetime.now(UTC))
            saas.audit_usage(conn, "org", "evaluation.completed", "run")
        conn.execute.assert_not_called()

    def test_access_checks_permission_before_entitlements(self):
        conn = MagicMock()
        conn.execute.return_value.fetchone.return_value = ("developer",)
        with patch.object(hosted.iam, "platform_admin", return_value=False), patch.object(saas, "ensure") as guard:
            with self.assertRaises(HTTPException):
                hosted.access(conn, "developer", "org", "manage")
            guard.assert_not_called()
        with patch.object(saas, "ensure") as guard, patch.object(saas, "api_usage"):
            self.assertEqual(hosted.access(conn, "developer", "org"), "developer")
            guard.assert_called_once_with(conn, "org", write=False)

    def test_audit_uses_same_transaction_and_excludes_failures(self):
        conn = MagicMock()
        with patch.object(saas, "audit_usage") as meter:
            audit.record(conn, "org", "actor", "evaluation.completed", "run")
            meter.assert_called_once_with(conn, "org", "evaluation.completed", "run")
            meter.reset_mock()
            audit.record(conn, "org", "actor", "evaluation.completed", "run", outcome="failed")
            meter.assert_not_called()
        with patch.object(saas, "audit_usage", side_effect=HTTPException(429, "quota")):
            conn.reset_mock()
            with self.assertRaises(HTTPException):
                audit.record(conn, "org", "actor", "evaluation.completed", "run")
            conn.execute.assert_not_called()

    def test_api_meter_uses_server_request_context_only(self):
        with patch.object(saas, "consume") as consume:
            saas.api_usage(None, "org")
            consume.assert_not_called()
            token = saas.http_usage_id.set("server-generated")
            try:
                saas.api_usage(None, "org")
                consume.assert_called_once_with(None, "org", "api_requests", "http:server-generated")
            finally:
                saas.http_usage_id.reset(token)

    def test_existing_membership_role_change_does_not_allocate_seat(self):
        with patch.object(saas, "audit_usage") as meter:
            audit.record(MagicMock(), "org", "admin", "membership.changed", "user", previous_ref="developer", new_ref="auditor")
            meter.assert_not_called()

    def test_retention_exact_boundary(self):
        at = datetime(2026, 12, 30, tzinfo=UTC)
        with patch.object(saas, "enabled", return_value=True), patch.object(saas, "tenant", return_value=(None, None, None, None, 30)):
            saas.retention(None, "org", at, at + timedelta(days=30))
            with self.assertRaises(HTTPException):
                saas.retention(None, "org", at, at + timedelta(days=30, microseconds=1))

    def test_worker_checks_lifecycle_before_provider(self):
        from appsec import posture_worker
        connection = MagicMock()
        connection.__enter__.return_value = connection
        with patch.object(posture_worker, "connect", return_value=connection), patch.object(saas, "repository_guard", side_effect=HTTPException(403, "suspended")), patch.object(posture_worker, "configured") as provider:
            with self.assertRaises(HTTPException):
                posture_worker.process_schedule("repo", "production")
            provider.assert_not_called()


@unittest.skipUnless(os.environ.get("APPSEC_TEST_DATABASE_URL"), "disposable PostgreSQL required")
class ProductDatabaseTests(unittest.TestCase):
    def setUp(self):
        from appsec import saas_api
        from appsec.history import connect
        from appsec.migrations import upgrade
        self.env = patch.dict(os.environ, {"APPSEC_SAAS_ENABLED": "true", "APPSEC_BILLING_PROVIDER": "mock"})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.conn = connect(os.environ["APPSEC_TEST_DATABASE_URL"])
        self.addCleanup(self.conn.close)
        upgrade(self.conn)
        self.conn.commit()
        self.actor = "synthetic-" + uuid.uuid4().hex
        result = saas_api.signup(saas_api.Signup(name="Synthetic"), user=self.actor, conn=self.conn, idempotency_key=uuid.uuid4().hex)
        self.org = result["organization_id"]
        self.conn.commit()

    def register(self):
        return hosted.register(self.org, {"name": "example", "repository": "synthetic/" + uuid.uuid4().hex}, user=self.actor, conn=self.conn)

    def test_application_limit_rolls_back_and_disabled_mode_is_unchanged(self):
        for _ in range(3):
            with self.conn.transaction():
                self.register()
        with self.assertRaises(HTTPException) as raised, self.conn.transaction():
            self.register()
        self.assertEqual(raised.exception.status_code, 429)
        self.assertEqual(saas.usage(self.conn, self.org, "applications", saas.period(saas.instant())), 3)
        self.conn.commit()
        with patch.dict(os.environ, {"APPSEC_SAAS_ENABLED": "false"}), self.conn.transaction():
            self.register()

    def test_concurrent_application_limit(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier

        from appsec.history import connect

        barrier = Barrier(4)
        def register_one(index):
            with connect(os.environ["APPSEC_TEST_DATABASE_URL"]) as conn:
                barrier.wait(timeout=10)
                try:
                    with conn.transaction():
                        hosted.register(self.org, {"name": "concurrent", "repository": "synthetic/" + uuid.uuid4().hex}, user=self.actor, conn=conn)
                    return 201
                except HTTPException as exc:
                    return exc.status_code
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(register_one, range(4)))
        self.assertEqual(sorted(results), [201, 201, 201, 429])
        self.assertEqual(saas.usage(self.conn, self.org, "applications", saas.period(saas.instant())), 3)

    def test_ci_retries_count_once_and_suspension_blocks(self):
        from starlette.requests import Request

        from appsec.core import target
        from appsec.milestone2 import load, make_run, resolve
        app = self.register()
        repo = app["repository_id"]
        identity = self.conn.execute("SELECT identity FROM repositories WHERE id=%s", (repo,)).fetchone()[0]
        credential = hosted.credential(repo, user=self.actor, conn=self.conn)
        evidence = load("examples/m2/evidence-a.json")
        for item in evidence.values():
            if item is not None:
                item["repository"] = identity
        run = make_run("synthetic-upload", resolve(load("examples/m2/baseline.json"), load("examples/m2/repo-a.json")), target(identity, "a" * 40), evidence, {"version": 1, "exceptions": []}, "2026-12-04T00:00:00Z")
        request = Request({"type": "http", "headers": [(b"authorization", ("Bearer " + credential["token"]).encode())]})
        self.conn.commit()
        for _ in range(2):
            with self.conn.transaction():
                hosted.upload(run, request, self.conn)
        self.assertEqual(saas.usage(self.conn, self.org, "evaluations", saas.period(saas.instant())), 1)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM saas_storage WHERE org_id=%s", (self.org,)).fetchone()[0], 1)
        self.conn.execute("UPDATE saas_tenants SET lifecycle='suspended' WHERE org_id=%s", (self.org,))
        self.conn.commit()
        with self.assertRaises(HTTPException), self.conn.transaction():
            hosted.upload(run, request, self.conn)
        self.assertEqual(hosted.access(self.conn, self.actor, self.org), "organization_admin")
        with self.assertRaises(HTTPException):
            hosted.access(self.conn, "other-tenant-user", self.org)

    def test_http_application_quota_and_tenant_isolation(self):
        from fastapi.testclient import TestClient
        def connection():
            with self.conn.transaction():
                yield self.conn
        hosted.app.dependency_overrides[hosted.db] = connection
        hosted.app.dependency_overrides[hosted.subject] = lambda: self.actor
        self.addCleanup(hosted.app.dependency_overrides.clear)
        client = TestClient(hosted.app)
        for i in range(4):
            response = client.post(f"/api/v1/orgs/{self.org}/applications", json={"name": "example", "repository": "synthetic/" + uuid.uuid4().hex})
            self.assertEqual(response.status_code, 201 if i < 3 else 429)
        response = client.post(f"/api/v1/orgs/{uuid.uuid4()}/applications", json={"name": "other", "repository": "other/repo"})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(saas.usage(self.conn, self.org, "api_requests", saas.period(saas.instant())), 3)


    def http_client(self):
        from fastapi.testclient import TestClient

        from appsec import administration_api
        from appsec.history import connect
        def connection():
            with connect(os.environ["APPSEC_TEST_DATABASE_URL"]) as conn:
                yield conn
        for dependency in (hosted.db, administration_api.database):
            hosted.app.dependency_overrides[dependency] = connection
        for dependency in (hosted.subject, administration_api.identity):
            hosted.app.dependency_overrides[dependency] = lambda: self.actor
        self.addCleanup(hosted.app.dependency_overrides.clear)
        return TestClient(hosted.app)

    def test_http_last_slot_race_and_dashboard(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        client = self.http_client()
        url = f"/api/v1/orgs/{self.org}/applications"
        def create():
            return client.post(url, json={"name":"synthetic", "repository":"synthetic/"+uuid.uuid4().hex})
        self.assertEqual(create().status_code, 201)
        self.assertEqual(create().status_code, 201)
        barrier = Barrier(2)
        def race(_):
            barrier.wait(timeout=10)
            return create().status_code
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(race, range(2))), [201,429])
        dashboard = client.get(f"/api/v1/saas/orgs/{self.org}/usage")
        self.assertEqual(dashboard.status_code,200)
        self.assertEqual(dashboard.json()["current_gauges"]["applications"],3)
        self.assertEqual(dashboard.json()["counters"]["api_requests"],3)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM applications WHERE org_id=%s",(self.org,)).fetchone()[0],3)

    def test_http_upload_retry_and_dashboard_reconcile(self):
        from appsec.core import target
        from appsec.milestone2 import load, make_run, resolve
        client = self.http_client()
        identity = "synthetic/"+uuid.uuid4().hex
        created = client.post(f"/api/v1/orgs/{self.org}/applications",json={"name":"synthetic","repository":identity})
        self.assertEqual(created.status_code,201)
        repo = created.json()["repository_id"]
        credential = client.post(f"/api/v1/repositories/{repo}/credentials")
        self.assertEqual(credential.status_code,201)
        evidence = load("examples/m2/evidence-a.json")
        for item in evidence.values():
            if item is not None:item["repository"]=identity
        run = make_run("http-retry",resolve(load("examples/m2/baseline.json"),load("examples/m2/repo-a.json")),target(identity,"a"*40),evidence,{"version":1,"exceptions":[]},"2026-12-04T00:00:00Z")
        headers={"Authorization":"Bearer "+credential.json()["token"]}
        for _ in range(2):
            response=client.post("/api/v1/ci/runs",json=run,headers=headers)
            self.assertEqual(response.status_code,200,response.text)
        dashboard=client.get(f"/api/v1/saas/orgs/{self.org}/usage").json()
        rows=self.conn.execute("SELECT count(*),sum(amount) FROM saas_usage WHERE org_id=%s AND metric='evaluations'",(self.org,)).fetchone()
        self.assertEqual(rows,(1,1))
        self.assertEqual(dashboard["counters"]["evaluations"],1)
        self.assertEqual(dashboard["current_gauges"]["evidence_bytes"],self.conn.execute("SELECT sum(bytes) FROM saas_storage WHERE org_id=%s",(self.org,)).fetchone()[0])
        # A conflicting retry must roll back all attempted metering.
        changed=dict(run,evaluated_at="2026-12-05T00:00:00Z")
        response=client.post("/api/v1/ci/runs",json=changed,headers=headers)
        self.assertEqual(response.status_code,409)
        self.assertEqual(client.get(f"/api/v1/saas/orgs/{self.org}/usage").json()["counters"],dashboard["counters"])
