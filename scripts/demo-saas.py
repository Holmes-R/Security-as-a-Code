#!/usr/bin/env python3
"""Synthetic end-to-end SaaS lifecycle demonstration.

Requires a disposable PostgreSQL (APPSEC_TEST_DATABASE_URL). Performs no
external payment, provisioning, publication or communication.
"""

import json
import os
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "runs" / "m14" / "demo.json"
DSN = os.environ.get("APPSEC_TEST_DATABASE_URL") or os.environ.get("APPSEC_DATABASE_URL")

if not DSN:
    print("APPSEC_TEST_DATABASE_URL or APPSEC_DATABASE_URL is required", file=sys.stderr)
    raise SystemExit(2)

os.environ["APPSEC_SAAS_ENABLED"] = "true"
os.environ.setdefault("APPSEC_BILLING_PROVIDER", "mock")

sys.path.insert(0, str(ROOT))

from psycopg.types.json import Jsonb

from appsec import billing, hosted, saas, saas_api
from appsec.adapters import django_source, semgrep_report
from appsec.core import read_evidence
from appsec.core import target as make_target
from appsec.history import connect, ingest
from appsec.migrations import upgrade, verify
from appsec.milestone2 import make_run, resolve


def policy():
    return {
        "version": 2,
        "application": "synthetic",
        "controls": {
            "secrets.no_findings": {
                "mandatory": True,
                "scope": "committed-tree",
                "parameters": {},
            },
            "semgrep.severity_threshold": {
                "mandatory": True,
                "scope": "committed-tree",
                "parameters": {"threshold": "error"},
            },
            "django.hsts": {
                "mandatory": True,
                "scope": "committed-tree",
                "parameters": {"min_seconds": 3600, "settings_path": "settings.py"},
            },
        },
    }


def synthetic_run(repository, commit, findings=(), approvals=None, run_id=None):
    target = make_target(repository, commit)
    secrets = read_evidence(ROOT / "fixtures/clean.json")
    secrets = {**secrets, "repository": repository, "commit": commit}
    observations = {
        "secrets.no_findings": secrets,
        "semgrep.severity_threshold": semgrep_report(
            {
                "results": [
                    {"extra": {"severity": "ERROR"}, "lines": "DO_NOT_EXPORT"}
                    for _ in findings
                ],
                "errors": [],
            },
            target,
            "1.100",
            "rules-sha",
            0,
        ),
        "django.hsts": django_source(
            "SECURE_HSTS_SECONDS = 7200", "settings.py", target
        ),
    }
    approvals = approvals or {"version": 1, "exceptions": []}
    return make_run(
        run_id or "synthetic-" + uuid.uuid4().hex,
        resolve(policy(), {"version": 2, "application": "synthetic", "controls": {}}),
        target,
        observations,
        approvals,
        datetime.now(UTC).isoformat().replace("+00:00", "Z"),
    )


def main():
    steps = []
    with connect(DSN) as conn:
        upgrade(conn)
        upgrade(conn)
        verify(conn)
        steps.append(("provision_schema", {"migrations": "idempotent", "verified": True}))

        customer = "synthetic-customer-" + uuid.uuid4().hex[:8]
        approver = "synthetic-approver-" + uuid.uuid4().hex[:8]
        signup = saas_api.signup(
            saas_api.Signup(name="Synthetic Customer", workspace="primary", plan="professional"),
            user=customer,
            conn=conn,
            idempotency_key="demo-signup",
        )
        org = signup["organization_id"]
        duplicate = saas_api.signup(
            saas_api.Signup(name="Synthetic Customer", workspace="primary", plan="professional"),
            user=customer,
            conn=conn,
            idempotency_key="demo-signup",
        )
        steps.append(("signup", {"organization": org, "idempotent": duplicate["duplicate"]}))

        for subject, role in [(customer, "organization_admin"), (approver, "approver")]:
            conn.execute(
                "INSERT INTO memberships VALUES (%s,%s,%s) ON CONFLICT (org_id,subject) DO UPDATE SET role=EXCLUDED.role",
                (org, subject, role),
            )
        steps.append(("invitations", {"members": [customer, approver]}))

        subscription = saas_api.subscription(
            org,
            saas_api.SubscriptionChange(plan="business"),
            user=customer,
            conn=conn,
            idempotency_key="demo-subscription",
        )
        steps.append(("subscription", subscription))

        repository = "synthetic/demo-" + uuid.uuid4().hex[:8]
        application = hosted.register(
            org,
            {"name": "Synthetic-App", "repository": repository},
            user=customer,
            conn=conn,
        )
        repo = application["repository_id"]
        steps.append(("application", application))

        published = hosted.policy_update(
            org, policy(), user=customer, conn=conn
        )
        steps.append(("policy", published))

        run = synthetic_run(repository, "a" * 40, findings=[1])
        ingest(conn, run)
        conn.execute(
            "INSERT INTO hosted_runs VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
            (repo, run["run_id"], run["run_id"]),
        )
        saas.consume(conn, org, "evaluations", "evaluation:" + run["run_id"])
        steps.append(
            (
                "evaluation",
                {
                    "run_id": run["run_id"],
                    "gate": run["decision"]["gate"],
                    "results": [
                        {"control": r["control_id"], "decision": r["decision"]}
                        for r in run["decision"]["results"]
                    ],
                },
            )
        )

        finding = next(
            r
            for r in run["decision"]["results"]
            if r["control_id"] == "semgrep.severity_threshold"
        )
        steps.append(("review", {"control": finding["control_id"], "decision": finding["decision"]}))

        request = hosted.request_exception(
            repo,
            {
                "id": "EX-SYNTHETIC",
                "control": "semgrep.severity_threshold",
                "scope": "committed-tree",
                "owner": "team",
                "reason": "synthetic demonstration",
                "expires_at": (datetime.now(UTC) + timedelta(days=1))
                .isoformat()
                .replace("+00:00", "Z"),
            },
            user=customer,
            conn=conn,
        )
        hosted.review_exception(
            repo, request["id"], {"approve": True}, user=approver, conn=conn
        )
        steps.append(("exception", {"id": request["id"], "status": "approved"}))
        approved = conn.execute(
            "SELECT body FROM exception_reviews WHERE id=%s", (request["id"],)
        ).fetchone()[0]
        reevaluated = synthetic_run(
            repository,
            "a" * 40,
            findings=[1],
            approvals={"version": 1, "exceptions": [approved]},
        )
        steps.append(
            (
                "exception_effect",
                {
                    "gate_before": run["decision"]["gate"],
                    "gate_after": reevaluated["decision"]["gate"],
                    "exception_changed_gate": next(
                        r for r in reevaluated["decision"]["results"]
                        if r["control_id"] == "semgrep.severity_threshold"
                    )["exception_changed_gate"],
                },
            )
        )

        # Remediation/verification is a domain workflow covered by the milestone 4
        # suite. Here we record the SaaS-visible verification event without
        # fabricating a merged revision.
        conn.execute(
            "INSERT INTO audit_events(org_id,actor,event,resource,correlation_id,details,outcome) VALUES (%s,%s,%s,%s,%s,%s,%s)",
            (org, customer, "remediation.verified", repo, "demo", Jsonb({}), "synthetic"),
        )
        steps.append(("verification", {"status": "synthetic_domain_event"}))

        report_id = str(uuid.uuid4())
        conn.execute(
            "INSERT INTO analytics_reports(id,org_id,owner,template_id,scheduled_for,body) VALUES (%s,%s,%s,NULL,NULL,%s)",
            (report_id, org, customer, Jsonb({"summary": "Synthetic compliance report"})),
        )
        saas.consume(conn, org, "reports", "report:" + report_id)
        steps.append(("report", {"id": report_id}))

        period = saas.period(saas.instant())
        usage = {
            metric: saas.usage(conn, org, metric, period)
            for metric in sorted(saas.COUNTERS)
        }
        assert usage["evaluations"] >= 1 and usage["reports"] >= 1
        steps.append(("usage", {"period": period, "counters": usage}))

        change = saas_api.subscription(
            org,
            saas_api.SubscriptionChange(plan="enterprise"),
            user=customer,
            conn=conn,
            idempotency_key="demo-upgrade",
        )
        profile = saas_api.profile(org, user=customer, conn=conn)
        assert profile["plan"] == "enterprise"
        steps.append(
            (
                "subscription_change",
                {"plan": profile["plan"], "apps": profile["entitlements"]["applications"], "result": change["status"]},
            )
        )

        event = billing.BillingEvent(
            id="evt-demo-" + uuid.uuid4().hex[:8],
            subscription_id=change["subscription_id"],
            sequence=change["sequence"] + 1,
            test_only=True,
            plan="business",
            revision=1,
            status="active",
            invoice_id="inv-demo-" + uuid.uuid4().hex[:8],
            invoice_status="paid",
            amount_minor=0,
            currency="USD",
        )
        applied = saas_api.apply_event(conn, event)
        replayed = saas_api.apply_event(conn, event)
        webhook_profile = saas_api.profile(org, user=customer, conn=conn)
        assert webhook_profile["plan"] == "business"
        steps.append(
            (
                "billing_webhook",
                {
                    "applied": applied["applied"],
                    "duplicate": replayed["duplicate"],
                    "plan": webhook_profile["plan"],
                    "payment": webhook_profile["payment_status"],
                },
            )
        )

        exported = saas_api.export(
            org, section="memberships", offset=0, user=customer, conn=conn
        )
        steps.append(("export", {"section": "memberships", "rows": len(exported["items"])}))

        requested = saas_api.closure(org, user=customer, conn=conn)
        closed_profile = saas_api.profile(org, user=customer, conn=conn)
        assert closed_profile["lifecycle"] == "closure_requested"
        steps.append(
            (
                "closure",
                {
                    "status": requested["status"],
                    "data_deleted": requested["data_deleted"],
                    "lifecycle": closed_profile["lifecycle"],
                },
            )
        )

        assert len(steps) == 17, f"expected 17 recorded steps, got {len(steps)}"
        conn.commit()

    report = {
        "milestone": 14,
        "observed_at": datetime.now(UTC).isoformat(),
        "database": "disposable PostgreSQL 16",
        "external_calls": False,
        "steps": [{"step": name, "result": result} for name, result in steps],
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2, default=str) + "\n")
    for name, result in steps:
        print(f"- {name}: {json.dumps(result, default=str)}")
    print(f"Saved {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
