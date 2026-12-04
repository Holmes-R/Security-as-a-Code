"""Production contracts, deterministic failure injection and optional disposable-PostgreSQL coverage."""

import os
import tempfile
import unittest
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock, patch

from appsec import telemetry
from appsec.audit import sanitize
from appsec.config import ConfigurationError, DirectorySecrets, Settings, secret
from appsec.core import InputError
from appsec.database import Pool, PoolTimeout
from appsec.iam import ORG_ROLES, allowed
from appsec.jobs import backoff
from appsec.pagination import decode, encode


class ConfigurationTests(unittest.TestCase):
    def test_modes_and_production_fail_closed(self):
        for mode in ["development", "testing", "staging", "production"]:
            self.assertEqual(Settings.from_env({"APPSEC_ENV": mode}).environment, mode)
        for env in [
            {"APPSEC_ENV": "typo"},
            {"APPSEC_POOL_SIZE": "0"},
            {"APPSEC_JOB_TIMEOUT": "oops"},
            {"APPSEC_AUTO_MIGRATE": "1"},
        ]:
            with self.assertRaises(ConfigurationError):
                Settings.from_env(env)
        cfg = Settings.from_env(
            {
                "APPSEC_ENV": "production",
                "APPSEC_DATABASE_URL": "postgresql://service:PRIVATE@postgres.internal/appsec?sslmode=verify-full",
                "PUBLIC_URL": "https://appsec.example",
                "OIDC_ISSUER": "https://idp.example/realm",
                "OIDC_JWKS_URL": "https://idp.example/certs",
                "OIDC_CLIENT_ID": "appsec-production",
            }
        )
        cfg.validate_startup()
        self.assertNotIn("PRIVATE", repr(cfg))
        for updates in [
            {"public_url": "http://appsec.example"},
            {"auto_migrate": True},
            {"database_url": "postgresql://user:pass@pg/appsec"},
            {"oidc_client_id": "appsec-local"},
        ]:
            from dataclasses import replace

            with self.assertRaises(ConfigurationError):
                replace(cfg, **updates).validate_startup()

    def test_projected_secrets_and_path_escape(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            (path / "DB").write_text("private-dsn\n")
            self.assertEqual(DirectorySecrets(root).resolve("DB"), "private-dsn")
            self.assertEqual(secret("DB", {"DB_FILE": str(path / "DB")}), "private-dsn")
            for reference in ["../DB", "/etc/passwd", "a/b"]:
                with self.assertRaises(ConfigurationError):
                    DirectorySecrets(root).resolve(reference)
            (path / "ESCAPE").symlink_to("/etc/passwd")
            with self.assertRaises(ConfigurationError):
                DirectorySecrets(root).resolve("ESCAPE")


class AuthorizationAndAuditTests(unittest.TestCase):
    def test_roles_do_not_escalate(self):
        self.assertEqual(
            {
                p
                for p in ["read", "request", "manage", "approve", "members", "platform"]
                if allowed("auditor", p)
            },
            {"read"},
        )
        self.assertTrue(allowed("security_engineer", "approve"))
        self.assertFalse(allowed("security_engineer", "members"))
        self.assertTrue(allowed("organization_admin", "members"))
        self.assertFalse(allowed("organization_admin", "platform"))
        self.assertTrue(allowed("platform_admin", "platform"))
        self.assertNotIn("platform_admin", ORG_ROLES)
        self.assertFalse(allowed("unknown", "read"))

    def test_redaction_excludes_payloads_and_errors(self):
        value = sanitize(
            {
                "reason": "SECRET_MATCH",
                "token": "SECRET_MATCH",
                "snippet": "SECRET_MATCH",
                "role": "developer",
                "decision": "fail",
            }
        )
        self.assertNotIn("SECRET_MATCH", str(value))
        self.assertEqual(value, {"role": "developer", "decision": "fail"})
        with patch.object(telemetry, "_send") as send:
            telemetry.ErrorTracker("https://collector.example").capture(
                ValueError("SECRET_MATCH"), "test"
            )
            self.assertNotIn("SECRET_MATCH", str(send.call_args))
        telemetry.metric("appsec_test_total", 2, component="test")
        self.assertIn("appsec_test_total", telemetry.exposition())

    def test_cursor_roundtrip_and_tamper(self):
        at = datetime.now(UTC)
        self.assertEqual(decode(encode(at, "run-a")), (at, "run-a"))
        for value in ["!!!", "a" * 2000, "e30"]:
            with self.assertRaises(InputError):
                decode(value)


class FakeConnection:
    def __init__(self, *args):
        self.closed = False
        self.commits = 0
        self.rollbacks = 0

    def execute(self, *args):
        return self

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        self.closed = True


class PoolTests(unittest.TestCase):
    def test_reuse_rollback_capacity_and_shutdown(self):
        pool = Pool("dsn", size=1, timeout=0.02, factory=FakeConnection)
        with (
            pool.connection() as conn,
            self.assertRaises(PoolTimeout),
            pool.connection(),
        ):
            pass
        with self.assertRaises(ValueError), pool.connection() as again:
            self.assertIs(conn, again)
            raise ValueError("transaction failed")
        self.assertEqual(conn.rollbacks, 1)
        self.assertEqual(pool.total, 1)
        pool.close()
        self.assertTrue(conn.closed)
        with self.assertRaises(PoolTimeout):
            pool.acquire()

    def test_factory_failure_does_not_exhaust_pool(self):
        pool = Pool("dsn", factory=Mock(side_effect=OSError("offline")))
        with self.assertRaises(OSError):
            pool.acquire()
        self.assertEqual(pool.total, 0)


class JobPolicyTests(unittest.TestCase):
    def test_backoff_is_exponential_and_capped(self):
        self.assertEqual(
            [backoff(a, 5, 40) for a in range(1, 7)], [5, 10, 20, 40, 40, 40]
        )
        with self.assertRaises(ValueError):
            backoff(0)

    def test_fence_rejects_cancelled_or_old_lease(self):
        from appsec.core import InputError
        from appsec.jobs import fence

        for row in [
            None,
            ("running", True, "token", True),
            ("running", False, "old", True),
            ("running", False, "token", False),
        ]:
            conn = Mock()
            conn.execute.return_value.fetchone.return_value = row
            with self.assertRaises(InputError):
                fence(conn, "id", "token")
        conn = Mock()
        conn.execute.return_value.fetchone.return_value = (
            "running",
            False,
            "token",
            True,
        )
        fence(conn, "id", "token")

    def test_fresh_worker_timeout_kills_process_group(self):
        from appsec.posture_worker import supervise

        cfg = Settings(job_timeout=1)
        child = Mock()
        child.pid = 999
        child.poll.return_value = None
        child.returncode = -15

        @contextmanager
        def connection(*args):
            yield Mock()

        with (
            patch("appsec.posture_worker.subprocess.Popen", return_value=child),
            patch("appsec.posture_worker.os.killpg") as kill,
            patch("appsec.posture_worker.time.monotonic", side_effect=[0, 2, 3]),
            patch("appsec.posture_worker.connect", connection),
            patch("appsec.jobs.finish", return_value="retry"),
            patch("appsec.jobs.heartbeat"),
        ):
            supervise({"id": "job", "token": "lease", "attempt": 1}, "worker", cfg)
        kill.assert_called_once()
        child.wait.assert_called()

    def test_real_hung_child_is_terminated(self):
        import subprocess
        import sys
        import time

        from appsec import posture_worker

        original = subprocess.Popen
        children = []

        def launch(*args, **kwargs):
            child = original(
                [sys.executable, "-c", "import time; time.sleep(60)"], **kwargs
            )
            children.append(child)
            return child

        conn = Mock()
        conn.execute.return_value.fetchone.return_value = (False, "lease")

        @contextmanager
        def database(*args):
            yield conn

        start = time.monotonic()
        with (
            patch.object(posture_worker.subprocess, "Popen", side_effect=launch),
            patch.object(posture_worker, "connect", database),
            patch("appsec.jobs.finish", return_value="retry"),
            patch("appsec.jobs.heartbeat"),
        ):
            posture_worker.supervise(
                {"id": "job", "token": "lease", "attempt": 1},
                "worker",
                Settings(job_timeout=1),
            )
        self.assertIsNotNone(children[0].poll())
        self.assertLess(time.monotonic() - start, 5)


@unittest.skipUnless(
    os.environ.get("APPSEC_TEST_DATABASE_URL"), "disposable PostgreSQL required"
)
class OperationsDatabaseTests(unittest.TestCase):
    def test_migration_checksums_and_queue_state_machine(self):
        import uuid

        from appsec import jobs
        from appsec.history import connect
        from appsec.migrations import upgrade, verify

        cfg = Settings(job_attempts=2, retry_base=1)
        with connect(os.environ["APPSEC_TEST_DATABASE_URL"]) as conn:
            upgrade(conn)
            upgrade(conn)
            verify(conn)
            oid, aid, rid = [str(uuid.uuid4()) for _ in range(3)]
            conn.execute("INSERT INTO organizations VALUES (%s,%s)", (oid, "Ops"))
            conn.execute(
                "INSERT INTO applications VALUES (%s,%s,%s)", (aid, oid, "Generated")
            )
            conn.execute(
                "INSERT INTO repositories VALUES (%s,%s,%s)", (rid, aid, "ops/" + rid)
            )
            first = jobs.enqueue(conn, rid, "test", 1, 2)
            self.assertEqual(first, jobs.enqueue(conn, rid, "test", 1, 2))
            jobs.enqueue(conn, rid, "test", 2, 2)
            self.assertEqual(
                conn.execute(
                    "SELECT count(*) FROM reliable_jobs WHERE repo_id=%s", (rid,)
                ).fetchone()[0],
                1,
            )
            job = jobs.claim(conn, cfg)
            self.assertIsNotNone(job)
            self.assertEqual(jobs.finish(conn, job, False, cfg), "retry")
            conn.execute(
                "UPDATE reliable_jobs SET available_at=now() WHERE id=%s", (first,)
            )
            job = jobs.claim(conn, cfg)
            self.assertEqual(jobs.finish(conn, job, False, cfg), "dead")
            jobs.enqueue(conn, rid, "test", 3, 2)
            self.assertEqual(
                conn.execute(
                    "SELECT count(*) FROM reliable_jobs WHERE repo_id=%s", (rid,)
                ).fetchone()[0],
                1,
            )
            conn.rollback()


@unittest.skipUnless(
    os.environ.get("APPSEC_TEST_DATABASE_URL"), "disposable PostgreSQL required"
)
class OperationsAPITests(unittest.TestCase):
    def test_auditor_membership_audit_service_expiry_and_pagination(self):
        import copy
        import uuid

        from fastapi.testclient import TestClient
        from test_milestone2 import run

        from appsec import hosted
        from appsec.history import connect
        from appsec.milestone2 import make_run

        dsn = os.environ["APPSEC_TEST_DATABASE_URL"]
        actor = {"subject": "admin-" + uuid.uuid4().hex}
        env = {
            "APPSEC_ENV": "testing",
            "APPSEC_DATABASE_URL": dsn,
            "APPSEC_AUTO_MIGRATE": "true",
            "OIDC_ISSUER": "http://idp.test",
            "OIDC_JWKS_URL": "http://idp.test/jwks",
            "OIDC_CLIENT_ID": "testing",
        }
        hosted.app.dependency_overrides[hosted.subject] = lambda: actor["subject"]
        try:
            with patch.dict(os.environ, env), TestClient(hosted.app) as client:
                organization = client.post(
                    "/api/v1/organizations", json={"name": "Ops testing"}
                ).json()["id"]
                repository_name = "ops/" + uuid.uuid4().hex
                repo = client.post(
                    f"/api/v1/orgs/{organization}/applications",
                    json={"name": "Generated", "repository": repository_name},
                ).json()["repository_id"]
                token = client.post(f"/api/v1/repositories/{repo}/credentials").json()[
                    "token"
                ]
                sample = copy.deepcopy(run())
                sample["target"]["repository"] = repository_name
                for e in sample["evidence"].values():
                    e["repository"] = repository_name
                for i in range(3):
                    snapshot = make_run(
                        "page-" + str(i),
                        sample["effective"],
                        sample["target"],
                        sample["evidence"],
                        {"version": 1, "exceptions": []},
                        sample["evaluated_at"],
                    )
                    self.assertEqual(
                        client.post(
                            "/api/v1/ci/runs",
                            json=snapshot,
                            headers={"Authorization": "Bearer " + token},
                        ).status_code,
                        200,
                    )
                page = client.get(
                    f"/api/v1/repositories/{repo}/run-history?limit=2"
                ).json()
                second = client.get(
                    f"/api/v1/repositories/{repo}/run-history",
                    params={"limit": 2, "cursor": page["next"]},
                ).json()
                self.assertEqual(len(page["items"]) + len(second["items"]), 3)
                administrator = actor["subject"]
                auditor = "auditor-" + uuid.uuid4().hex
                self.assertEqual(
                    client.put(
                        f"/api/v1/orgs/{organization}/memberships",
                        json={"subject": auditor, "role": "auditor"},
                    ).status_code,
                    200,
                )
                self.assertEqual(
                    client.put(
                        f"/api/v1/orgs/{organization}/memberships",
                        json={"subject": auditor, "role": "platform_admin"},
                    ).status_code,
                    422,
                )
                actor["subject"] = auditor
                self.assertEqual(
                    client.get(
                        f"/api/v1/repositories/{repo}/runs/page-0/export"
                    ).status_code,
                    200,
                )
                self.assertEqual(
                    client.post(
                        f"/api/v1/repositories/{repo}/exceptions", json={}
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    client.get(f"/api/v1/orgs/{organization}/audit/export").status_code,
                    200,
                )
                self.assertEqual(
                    client.get("/api/v1/operations/metrics").status_code, 403
                )
                actor["subject"] = administrator
                credential = client.post(
                    f"/api/v1/repositories/{repo}/service-identities",
                    json={"name": "build", "expires_at": "2099-01-01T00:00:00Z"},
                ).json()
                with connect(dsn) as conn:
                    conn.execute(
                        "UPDATE ci_credentials SET expires_at=now()-interval '1 second' WHERE id=%s",
                        (credential["id"],),
                    )
                self.assertEqual(
                    client.post(
                        "/api/v1/ci/runs",
                        json=snapshot,
                        headers={"Authorization": "Bearer " + credential["token"]},
                    ).status_code,
                    401,
                )
                records = client.get(
                    f"/api/v1/orgs/{organization}/audit/export"
                ).json()["items"]
                self.assertTrue(
                    any(r["event"] == "membership.changed" for r in records)
                )
                self.assertNotIn(token, str(records))
        finally:
            hosted.app.dependency_overrides.clear()
