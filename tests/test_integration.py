"""Milestone 5 checks. Database tests require a dedicated disposable database."""

import contextlib
import io
import json
import os
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from test_hosted import AVAILABLE
from test_milestone2 import run
from test_posture import policy

from appsec.cli import main

if AVAILABLE:
    from fastapi.testclient import TestClient
    from psycopg import OperationalError

    from appsec import hosted, posture_worker
    from appsec.history import connect
    from appsec.milestone2 import make_run

DSN = os.getenv("APPSEC_TEST_DATABASE_URL")


class OfflineTests(unittest.TestCase):
    def test_cli_replays_without_hosted_service(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "run.json"
            path.write_text(json.dumps(run()))
            output = io.StringIO()
            with (
                patch("socket.socket.connect", side_effect=OSError),
                contextlib.redirect_stdout(output),
            ):
                self.assertEqual(main(["replay", "--run", str(path)]), 0)
            self.assertEqual(json.loads(output.getvalue())["gate"], "allow")


@unittest.skipUnless(
    AVAILABLE and DSN, "requires disposable PostgreSQL and hosted dependencies"
)
class PlatformTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, APPSEC_DATABASE_URL=DSN, APPSEC_ENV="testing", OIDC_ISSUER="http://identity.test/realm", OIDC_JWKS_URL="http://identity.test/certs", OIDC_CLIENT_ID="testing")
        env.start()
        self.addCleanup(env.stop)
        self.actor = uuid.uuid4().hex
        hosted.app.dependency_overrides[hosted.subject] = lambda: self.actor
        self.addCleanup(hosted.app.dependency_overrides.clear)
        self.client = self.enterContext(TestClient(hosted.app))
        self.org = self.post("/organizations", {"name": "Integration"})["id"]
        self.identity = "local/" + uuid.uuid4().hex
        app = self.post(
            f"/orgs/{self.org}/applications",
            {"name": "Example", "repository": self.identity},
        )
        self.repo = app["repository_id"]
        self.root = "/repositories/" + self.repo

    def post(self, path, body, **kwargs):
        response = self.client.post("/api/v1" + path, json=body, **kwargs)
        self.assertTrue(
            response.is_success, (path, response.status_code, response.text)
        )
        return response.json()

    def test_database_recovery(self):
        with patch.object(hosted, "connect", side_effect=OperationalError("offline")):
            self.assertEqual(self.client.get("/health/ready").status_code, 503)
            self.assertEqual(self.client.get("/health/live").status_code, 200)
        self.assertEqual(self.client.get("/health/ready").status_code, 200)

    def test_approval_snapshot_and_expiry(self):
        token = self.post(self.root + "/credentials", {})["token"]
        sample = run()
        sample["target"] = dict(sample["target"], repository=self.identity)
        for item in sample["evidence"].values():
            item["repository"] = self.identity
        request = sample["exceptions"]["exceptions"][0].copy()
        del request["repository"], request["approver"]
        review = self.post(self.root + "/exceptions", request)
        reviewer = uuid.uuid4().hex
        response = self.client.put(
            f"/api/v1/orgs/{self.org}/memberships",
            json={"subject": reviewer, "role": "approver"},
        )
        self.assertEqual(response.status_code, 200)
        self.actor = reviewer
        self.post(
            self.root + "/exceptions/" + review["id"] + "/review", {"approve": True}
        )
        base = "/api/v1" + self.root
        approvals = self.client.get(base + "/exceptions/export").json()
        for name, at, expected in [
            ("active", sample["evaluated_at"], "allow"),
            ("expired", request["expires_at"], "block"),
        ]:
            snapshot = make_run(
                name,
                sample["effective"],
                sample["target"],
                sample["evidence"],
                approvals,
                at,
            )
            result = self.post(
                "/ci/runs", snapshot, headers={"Authorization": "Bearer " + token}
            )
            self.assertEqual(result["gate"], expected)
            self.assertEqual(self.client.get(base + "/runs/" + name).json(), snapshot)
        for query, expected in [
            ("gate=allow", "active"),
            ("gate=block", "expired"),
            ("limit=1&offset=1", "active"),
        ]:
            rows = self.client.get(base + "/runs?" + query).json()
            self.assertEqual([row["run_id"] for row in rows], [expected])

    def test_schedule_rollback_and_retry(self):
        version = self.post(f"/orgs/{self.org}/policies", policy())
        path = "/api/v1" + self.root + "/posture/staging"
        with patch("appsec.posture_api.configured"):
            response = self.client.put(
                path,
                json={
                    "policy_id": version["id"],
                    "interval": 3600,
                    "integration": "fixture",
                },
            )
            self.assertEqual(response.status_code, 200, response.text)
        with patch.object(posture_worker, "configured") as factory:
            factory.return_value.head.return_value = "a" * 40
            factory.return_value.read.return_value = "SECURE_HSTS_SECONDS = 7200\n"
            save = posture_worker.save

            def interrupted(*args):
                save(*args)
                raise InterruptedError

            with (
                patch.object(posture_worker, "save", interrupted),
                self.assertRaises(InterruptedError),
            ):
                posture_worker.process_schedule(self.repo, "staging")
            self.assertEqual(self.client.get(path).json()["runs"], [])
            posture_worker.process_schedule(self.repo, "staging")
            posture_worker.process_schedule(self.repo, "staging")
        state = self.client.get(path).json()
        self.assertEqual([r["decision"] for r in state["runs"]], ["pass"])
        with connect(DSN) as conn:
            self.assertEqual(
                conn.execute(
                    "SELECT count(*) FROM hosted_runs WHERE repo_id=%s", (self.repo,)
                ).fetchone()[0],
                1,
            )
