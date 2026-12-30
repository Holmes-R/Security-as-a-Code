"""Tenant state, versioned entitlements and transactional usage accounting."""

import os
from contextvars import ContextVar
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from .core import canonical, digest

http_usage_id = ContextVar("http_usage_id", default=None)

METRICS = {
    "applications",
    "users",
    "evaluations",
    "policy_templates",
    "evidence_bytes",
    "frameworks",
    "integrations",
    "ai_requests",
    "retention_days",
    "enterprise_identity",
    "reports",
    "api_requests",
    "integration_activity",
}
COUNTERS = {
    "evaluations",
    "ai_requests",
    "reports",
    "api_requests",
    "integration_activity",
}
GAUGES = {
    "applications": "SELECT count(*) FROM applications WHERE org_id=%s",
    "users": "SELECT count(*) FROM memberships WHERE org_id=%s",
    "frameworks": "SELECT count(*) FROM compliance_frameworks WHERE org_id=%s",
    "integrations": "SELECT count(*) FROM enterprise_integrations WHERE org_id=%s AND enabled",
    "policy_templates": "SELECT count(*) FROM plugin_versions WHERE org_id=%s AND manifest->>'kind'='policy_template' AND state<>'deprecated'",
    "evidence_bytes": "SELECT COALESCE(sum(bytes),0) FROM saas_storage WHERE org_id=%s",
}
EVENTS = {
    "evaluation.completed": "evaluations",
    "cloud.evaluated": "evaluations",
    "ai.request_completed": "ai_requests",
    "analytics.report_created": "reports",
    "compliance.report_generated": "reports",
    "integration.enqueued": "integration_activity",
}
GAUGE_EVENTS = {
    "application.created": "applications",
    "invitation.accepted": "users",
    "membership.synchronized": "users",
    "membership.changed": "users",
    "compliance.framework_created": "frameworks",
    "integration.registered": "integrations",
    "plugin.registered": "policy_templates",
}


class Entitlements(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    applications: int = Field(ge=0)
    users: int = Field(ge=1)
    evaluations: int = Field(ge=0)
    policy_templates: int = Field(ge=0)
    evidence_bytes: int = Field(ge=0)
    frameworks: int = Field(ge=0)
    integrations: int = Field(ge=0)
    ai_requests: int = Field(ge=0)
    retention_days: int = Field(ge=1, le=36500)
    enterprise_identity: bool
    reports: int = Field(ge=0)
    api_requests: int = Field(ge=0)
    integration_activity: int = Field(ge=0)


class Plan(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    key: Literal["community", "professional", "business", "enterprise"]
    revision: int = Field(ge=1)
    title: str = Field(min_length=1, max_length=80)
    trial_days: int = Field(ge=0, le=90)
    entitlements: Entitlements
    price_reference: str | None = Field(
        default=None, pattern=r"^[A-Za-z0-9_.:-]{1,120}$"
    )


def enabled():
    return os.environ.get("APPSEC_SAAS_ENABLED") == "true"


def instant():
    return datetime.now(UTC)


def period(at):
    if at.tzinfo is None:
        raise ValueError("timezone required")
    return at.astimezone(UTC).strftime("%Y-%m")


def writable(lifecycle, status, trial_end, at):
    return (
        lifecycle == "active"
        and status in ("active", "trialing")
        and not (status == "trialing" and (trial_end is None or at >= trial_end))
    )


def tenant(conn, org, lock=False):
    row = conn.execute(
        "SELECT t.lifecycle,t.payment_status,t.trial_end,p.body,t.retention_days FROM saas_tenants t JOIN saas_plans p ON (p.key,p.revision)=(t.plan_key,t.plan_revision) WHERE t.org_id=%s"
        + (" FOR UPDATE OF t" if lock else ""),
        (org,),
    ).fetchone()
    if not row:
        raise HTTPException(403, "organization requires SaaS provisioning")
    return row


def ensure(conn, org, write=True):
    if not enabled():
        return
    row = tenant(conn, org, lock=write)
    if row[0] == "closed" or write and not writable(row[0], row[1], row[2], instant()):
        raise HTTPException(
            403,
            "tenant is read-only; review lifecycle, trial or payment status in customer administration",
        )


def check_limit(limit, current, amount):
    if (
        type(limit) is not int
        or type(current) is not int
        or type(amount) is not int
        or min(limit, current, amount) < 0
    ):
        raise ValueError("invalid usage accounting")
    return current + amount <= limit


def usage(conn, org, metric, billing_period):
    if metric in GAUGES:
        return int(conn.execute(GAUGES[metric], (org,)).fetchone()[0])
    return int(
        conn.execute(
            "SELECT COALESCE(sum(amount),0) FROM saas_usage WHERE org_id=%s AND metric=%s AND period=%s",
            (org, metric, billing_period),
        ).fetchone()[0]
    )


def consume(conn, org, metric, key, amount=1, at=None):
    if not enabled():
        return
    if metric not in COUNTERS:
        raise ValueError("counter metric required")
    at = at or instant()
    row = tenant(conn, org, True)
    if not writable(row[0], row[1], row[2], at) and metric != "api_requests":
        raise HTTPException(403, "tenant cannot consume paid features")
    # One event key has one immutable amount and period even when retried next month.
    old = conn.execute(
        "SELECT amount FROM saas_usage WHERE org_id=%s AND metric=%s AND event_key=%s",
        (org, metric, key),
    ).fetchone()
    if old:
        if old[0] != amount:
            raise HTTPException(409, "usage event conflicts with original amount")
        return
    current = usage(conn, org, metric, period(at))
    limit = row[3]["entitlements"][metric]
    if not check_limit(limit, current, amount):
        raise HTTPException(429, "subscription quota exceeded: " + metric)
    conn.execute(
        "INSERT INTO saas_usage(org_id,metric,event_key,period,amount,occurred_at) VALUES (%s,%s,%s,%s,%s,%s)",
        (org, metric, key, period(at), amount, at),
    )
    if limit and (current + amount) * 100 >= limit * 80:
        conn.execute(
            "INSERT INTO saas_notifications(org_id,period,metric) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
            (org, period(at), metric),
        )


def preflight(conn, org, metric, amount=1):
    if not enabled():
        return
    ensure(conn, org)
    row = tenant(conn, org, True)
    if not check_limit(
        row[3]["entitlements"][metric],
        usage(conn, org, metric, period(instant())),
        amount,
    ):
        raise HTTPException(429, "subscription quota exceeded: " + metric)


def gauge(conn, org, metric):
    if not enabled():
        return
    ensure(conn, org)
    row = tenant(conn, org, True)
    if usage(conn, org, metric, period(instant())) > row[3]["entitlements"][metric]:
        raise HTTPException(429, "subscription quota exceeded: " + metric)


def storage(conn, org, key, data):
    if not enabled():
        return
    tenant(conn, org, True)
    if conn.execute(
        "SELECT 1 FROM saas_storage WHERE org_id=%s AND object_key=%s", (org, key)
    ).fetchone():
        return
    preflight(conn, org, "evidence_bytes", len(data))
    conn.execute("INSERT INTO saas_storage VALUES (%s,%s,%s)", (org, key, len(data)))


def feature(conn, org, key):
    ensure(conn, org)
    if enabled() and not tenant(conn, org)[3]["entitlements"][key]:
        raise HTTPException(403, "subscription feature unavailable: " + key)


def audit_usage(conn, org, event, resource):
    if not enabled() or org is None:
        return
    if event in EVENTS:
        consume(conn, org, EVENTS[event], event + ":" + str(resource))
    if event in GAUGE_EVENTS:
        gauge(conn, org, GAUGE_EVENTS[event])


def plan_digest(body):
    return digest(canonical(body))


def api_usage(conn, org):
    """Count successful authorized HTTP transactions, once per organization/request.

    The ID is generated by server middleware, never supplied by the caller.
    Internal jobs and offline functions do not count as API requests.
    """
    key = http_usage_id.get()
    if key is not None:
        consume(conn, org, "api_requests", "http:" + key)


def repository_guard(conn, repo):
    if not enabled():
        return
    org = conn.execute(
        "SELECT a.org_id FROM repositories r JOIN applications a ON a.id=r.app_id WHERE r.id=%s", (repo,)
    ).fetchone()
    if org:
        ensure(conn, org[0])


def attachment(conn, org, data):
    """Account content-addressed attachments before object-store side effects."""
    storage(conn, org, "attachment:" + digest(data), data)


def retention(conn, org, collected_at, retention_until):
    if enabled():
        days = tenant(conn, org)[4]
        if retention_until > collected_at + timedelta(days=days):
            raise HTTPException(422, "evidence retention exceeds organization setting")
