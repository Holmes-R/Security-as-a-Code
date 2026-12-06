"""Customer and platform workspaces; billing is test-only and tenant-scoped."""

import uuid
from datetime import timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Header, HTTPException, Query, Request
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from . import billing, iam, saas
from .administration_api import Connection, User, identifier
from .audit import record
from .core import canonical, digest
from .enterprise import ProviderError

router = APIRouter(prefix="/api/v1/saas")


class SaaSModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Signup(SaaSModel):
    name: str = Field(pattern=r"^[A-Za-z0-9_. -]{1,100}$")
    workspace: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,80}$", default="default")
    plan: Literal["community", "professional", "business", "enterprise"] = "community"


def customer(conn, user, org):
    org = identifier(org)
    # Deliberately independent of product suspension/quota: owners retain billing/export access.
    role = conn.execute(
        "SELECT role FROM memberships WHERE org_id=%s AND subject=%s", (org, user)
    ).fetchone()
    if not (role and iam.allowed(role[0], "members")) and not iam.platform_admin(
        conn, user
    ):
        raise HTTPException(403, "organization administrator required")
    return org


def platform(conn, user):
    if not iam.platform_admin(conn, user):
        raise HTTPException(403, "explicit platform administration required")


def plan(conn, key, revision=None):
    row = conn.execute(
        "SELECT body FROM saas_plans WHERE key=%s AND (%s::integer IS NULL OR revision=%s) ORDER BY revision DESC LIMIT 1",
        (key, revision, revision),
    ).fetchone()
    if not row:
        raise HTTPException(422, "configured plan unavailable")
    return saas.Plan.model_validate(row[0])


def provision(conn, org, user, selected, workspace):
    at = saas.instant()
    trial = at + timedelta(days=selected.trial_days) if selected.trial_days else None
    subscription = "sandbox-" + str(uuid.uuid5(uuid.NAMESPACE_URL, org))
    conn.execute(
        "INSERT INTO saas_tenants(org_id,plan_key,plan_revision,payment_status,trial_end,retention_days,created_by,subscription_id) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
        (
            org,
            selected.key,
            selected.revision,
            "trialing" if trial else "active",
            trial,
            selected.entitlements.retention_days,
            user,
            subscription,
        ),
    )
    conn.execute(
        "INSERT INTO saas_workspaces VALUES (%s,%s,%s)",
        (str(uuid.uuid4()), org, workspace),
    )
    record(
        conn,
        org,
        user,
        "tenant.provisioned",
        org,
        status="trialing" if trial else "active",
    )


@router.get("/plans")
def plans():
    # Plan data is served by the authenticated customer endpoint; this public capability flag
    # allows the welcome screen to avoid offering signup on legacy installations.
    return {"enabled": saas.enabled(), "billing": "test-only", "api_version": 1}


@router.get("/catalog")
def catalog(*, user: User, conn: Connection):
    return [
        r[0]
        for r in conn.execute(
            "SELECT DISTINCT ON(key) body FROM saas_plans ORDER BY key,revision DESC"
        ).fetchall()
    ]


@router.post("/signup", status_code=201)
def signup(
    body: Signup,
    *,
    user: User,
    conn: Connection,
    idempotency_key: Annotated[str, Header(min_length=1, max_length=100)],
):
    if not saas.enabled():
        raise HTTPException(409, "SaaS signup disabled")
    sha = digest(canonical(body.model_dump()))
    conn.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", ("signup:" + user,)
    )
    old = conn.execute(
        "SELECT request_digest,org_id FROM saas_signup WHERE subject=%s AND key=%s",
        (user, idempotency_key),
    ).fetchone()
    if old:
        if old[0] != sha:
            raise HTTPException(409, "signup key conflict")
        return {"organization_id": str(old[1]), "duplicate": True}
    # Avoid an unlimited free-trial organization factory for the same authenticated identity.
    if conn.execute(
        "SELECT 1 FROM saas_tenants WHERE created_by=%s AND lifecycle<>'closed'",
        (user,),
    ).fetchone():
        raise HTTPException(409, "an active self-service organization already exists")
    selected = plan(conn, body.plan)
    org = str(uuid.uuid4())
    conn.execute("INSERT INTO organizations VALUES (%s,%s)", (org, body.name))
    conn.execute(
        "INSERT INTO memberships VALUES (%s,%s,'organization_admin')", (org, user)
    )
    provision(conn, org, user, selected, body.workspace)
    conn.execute(
        "INSERT INTO saas_signup VALUES (%s,%s,%s,%s)",
        (user, idempotency_key, sha, org),
    )
    return {"organization_id": org, "workspace": body.workspace, "duplicate": False}


@router.get("/orgs/{org}")
def profile(org: str, *, user: User, conn: Connection):
    org = customer(conn, user, org)
    row = conn.execute(
        "SELECT o.name,t.lifecycle,t.plan_key,t.plan_revision,t.payment_status,t.trial_end,t.retention_days,t.settings,t.closure_requested_at FROM saas_tenants t JOIN organizations o ON o.id=t.org_id WHERE t.org_id=%s",
        (org,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "tenant is not provisioned")
    value = dict(
        zip(
            [
                "name",
                "lifecycle",
                "plan",
                "plan_revision",
                "payment_status",
                "trial_end",
                "retention_days",
                "settings",
                "closure_requested_at",
            ],
            row,
            strict=True,
        )
    )
    value["entitlements"] = plan(conn, row[2], row[3]).entitlements.model_dump()
    value["workspaces"] = [
        {"id": str(r[0]), "name": r[1]}
        for r in conn.execute(
            "SELECT id,name FROM saas_workspaces WHERE org_id=%s ORDER BY name", (org,)
        ).fetchall()
    ]
    value["onboarding"] = {
        "application_registered": bool(
            conn.execute(
                "SELECT 1 FROM applications WHERE org_id=%s LIMIT 1", (org,)
            ).fetchone()
        ),
        "policy_created": bool(
            conn.execute(
                "SELECT 1 FROM policy_drafts WHERE org_id=%s LIMIT 1", (org,)
            ).fetchone()
        ),
        "evaluation_submitted": bool(
            conn.execute(
                "SELECT 1 FROM hosted_runs h JOIN repositories r ON r.id=h.repo_id JOIN applications a ON a.id=r.app_id WHERE a.org_id=%s LIMIT 1",
                (org,),
            ).fetchone()
        ),
    }
    return value


class TenantSettings(SaaSModel):
    display_name: str = Field(pattern=r"^[A-Za-z0-9_. -]{1,100}$")
    retention_days: int = Field(ge=1, le=36500)
    support_contact: str = Field(default="", max_length=200)


@router.put("/orgs/{org}/settings")
def settings(org: str, body: TenantSettings, *, user: User, conn: Connection):
    org = customer(conn, user, org)
    row = saas.tenant(conn, org, True)
    if body.retention_days > row[3]["entitlements"]["retention_days"]:
        raise HTTPException(422, "retention exceeds plan entitlement")
    conn.execute(
        "UPDATE organizations SET name=%s WHERE id=%s", (body.display_name, org)
    )
    conn.execute(
        "UPDATE saas_tenants SET retention_days=%s,settings=%s WHERE org_id=%s",
        (body.retention_days, Jsonb({"support_contact": body.support_contact}), org),
    )
    record(conn, org, user, "tenant.settings_changed", org)
    return {
        "retention_days": body.retention_days,
        "policy_applies_to": "future evidence submissions; existing immutable records require operator retention processing",
    }


class Workspace(SaaSModel):
    name: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,80}$")


@router.post("/orgs/{org}/workspaces", status_code=201)
def workspace(org: str, body: Workspace, *, user: User, conn: Connection):
    org = customer(conn, user, org)
    saas.ensure(conn, org)
    identity = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO saas_workspaces VALUES (%s,%s,%s)", (identity, org, body.name)
    )
    record(conn, org, user, "workspace.created", identity)
    return {"id": identity, "name": body.name, "authorization_scope": "organization"}


@router.post("/orgs/{org}/closure")
def closure(org: str, *, user: User, conn: Connection):
    org = customer(conn, user, org)
    conn.execute(
        "UPDATE saas_tenants SET lifecycle='closure_requested',closure_requested_at=COALESCE(closure_requested_at,now()) WHERE org_id=%s AND lifecycle<>'closed'",
        (org,),
    )
    record(conn, org, user, "tenant.closure_requested", org)
    return {
        "status": "closure_requested",
        "data_deleted": False,
        "next": "Export data; platform operator reviews retention/legal holds and completes closure.",
    }


@router.get("/orgs/{org}/usage")
def usage(
    org: str,
    period: str | None = Query(None, pattern=r"^[0-9]{4}-(0[1-9]|1[0-2])$"),
    *,
    user: User,
    conn: Connection,
):
    org = customer(conn, user, org)
    period = period or saas.period(saas.instant())
    row = saas.tenant(conn, org)
    return {
        "period": period,
        "period_definition": "UTC calendar month",
        "plan": row[3],
        "counters": {
            m: saas.usage(conn, org, m, period) for m in sorted(saas.COUNTERS)
        },
        "current_gauges": {m: saas.usage(conn, org, m, period) for m in saas.GAUGES},
        "notifications": [
            {"period": r[0], "metric": r[1], "threshold_percent": 80}
            for r in conn.execute(
                "SELECT period,metric FROM saas_notifications WHERE org_id=%s AND period=%s ORDER BY metric",
                (org, period),
            ).fetchall()
        ],
    }


@router.get("/orgs/{org}/usage/history")
def usage_history(
    org: str, offset: int = Query(0, ge=0, le=100000), *, user: User, conn: Connection
):
    org = customer(conn, user, org)
    rows = conn.execute(
        "SELECT metric,event_key,period,amount,occurred_at FROM saas_usage WHERE org_id=%s ORDER BY occurred_at DESC,metric,event_key LIMIT 101 OFFSET %s",
        (org, offset),
    ).fetchall()
    return {
        "items": [
            dict(zip(["metric", "event_key", "period", "amount", "at"], r, strict=True))
            for r in rows[:100]
        ],
        "next_offset": offset + 100 if len(rows) > 100 else None,
    }


class SubscriptionChange(SaaSModel):
    plan: Literal["community", "professional", "business", "enterprise"]
    cancel: bool = False


@router.post("/orgs/{org}/subscription")
def subscription(
    org: str,
    body: SubscriptionChange,
    *,
    user: User,
    conn: Connection,
    idempotency_key: Annotated[str, Header(min_length=1, max_length=100)],
):
    org = customer(conn, user, org)
    saas.tenant(conn, org, True)
    sha = digest(canonical(body.model_dump()))
    old = conn.execute(
        "SELECT request_digest,result FROM saas_billing_commands WHERE org_id=%s AND key=%s",
        (org, idempotency_key),
    ).fetchone()
    if old:
        if old[0] != sha:
            raise HTTPException(409, "billing request key conflict")
        return old[1]
    selected = plan(conn, body.plan)
    sequence = (
        conn.execute(
            "SELECT billing_sequence FROM saas_tenants WHERE org_id=%s", (org,)
        ).fetchone()[0]
        + 1
    )
    try:
        result = billing.provider().change(
            org, selected.key, selected.revision, idempotency_key, sequence, body.cancel
        )
        if (
            result.plan != selected.key
            or result.revision != selected.revision
            or result.sequence != sequence
        ):
            raise billing.BillingError("mismatched provider response")
    except (billing.BillingError, ProviderError, ValueError, KeyError, OSError):
        raise HTTPException(
            503, "sandbox billing unavailable; no entitlement update"
        ) from None
    conn.execute(
        "UPDATE saas_tenants SET plan_key=%s,plan_revision=%s,payment_status=%s,trial_end=NULL,subscription_id=%s,billing_sequence=%s,retention_days=LEAST(retention_days,%s) WHERE org_id=%s",
        (
            selected.key,
            selected.revision,
            result.status,
            result.subscription_id,
            result.sequence,
            selected.entitlements.retention_days,
            org,
        ),
    )
    value = result.model_dump()
    conn.execute(
        "INSERT INTO saas_billing_commands(org_id,key,request_digest,result) VALUES (%s,%s,%s,%s)",
        (org, idempotency_key, sha, Jsonb(value)),
    )
    record(
        conn,
        org,
        user,
        "subscription.changed",
        org,
        status=result.status,
        version=selected.revision,
    )
    return value


def apply_event(conn, event):
    sha = billing.fingerprint(event)
    row = conn.execute(
        "SELECT org_id,billing_sequence FROM saas_tenants WHERE subscription_id=%s FOR UPDATE",
        (event.subscription_id,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "subscription unavailable")
    org = str(row[0])
    old = conn.execute(
        "SELECT digest,applied FROM saas_billing_events WHERE id=%s", (event.id,)
    ).fetchone()
    if old:
        if old[0] != sha:
            raise HTTPException(409, "billing event identity conflict")
        return {"duplicate": True, "applied": old[1]}
    selected = plan(conn, event.plan, event.revision)
    apply = event.sequence > row[1]
    if apply:
        conn.execute(
            "UPDATE saas_tenants SET plan_key=%s,plan_revision=%s,payment_status=%s,billing_sequence=%s,retention_days=LEAST(retention_days,%s) WHERE org_id=%s",
            (
                selected.key,
                selected.revision,
                event.status,
                event.sequence,
                selected.entitlements.retention_days,
                org,
            ),
        )
        if event.invoice_id:
            if (
                event.amount_minor is None
                or event.currency is None
                or event.invoice_status is None
            ):
                raise HTTPException(422, "incomplete invoice")
            prior = conn.execute(
                "SELECT org_id FROM saas_invoices WHERE id=%s", (event.invoice_id,)
            ).fetchone()
            if prior and str(prior[0]) != org:
                raise HTTPException(409, "invoice organization conflict")
            conn.execute(
                "INSERT INTO saas_invoices(id,org_id,status,amount_minor,currency) VALUES (%s,%s,%s,%s,%s) ON CONFLICT(id) DO UPDATE SET status=EXCLUDED.status,amount_minor=EXCLUDED.amount_minor,currency=EXCLUDED.currency,updated_at=now()",
                (
                    event.invoice_id,
                    org,
                    event.invoice_status,
                    event.amount_minor,
                    event.currency,
                ),
            )
    conn.execute(
        "INSERT INTO saas_billing_events(id,org_id,digest,body,applied) VALUES (%s,%s,%s,%s,%s)",
        (event.id, org, sha, Jsonb(event.model_dump()), apply),
    )
    record(
        conn,
        org,
        "service:billing",
        "billing.webhook_processed",
        event.id,
        status=event.status if apply else "ignored_stale",
    )
    return {"duplicate": False, "applied": apply}


@router.post("/billing/webhook")
async def webhook(request: Request, conn: Connection):
    try:
        event = billing.signed_event(await request.body(), request.headers)
    except (billing.BillingError, ValidationError, ValueError):
        raise HTTPException(401, "invalid sandbox billing event") from None
    return apply_event(conn, event)


@router.get("/orgs/{org}/invoices")
def invoices(
    org: str, offset: int = Query(0, ge=0, le=100000), *, user: User, conn: Connection
):
    org = customer(conn, user, org)
    rows = conn.execute(
        "SELECT id,status,amount_minor,currency,updated_at FROM saas_invoices WHERE org_id=%s ORDER BY updated_at DESC,id LIMIT 101 OFFSET %s",
        (org, offset),
    ).fetchall()
    return {
        "test_only": True,
        "items": [
            dict(
                zip(["id", "status", "amount_minor", "currency", "at"], r, strict=True)
            )
            for r in rows[:100]
        ],
        "next_offset": offset + 100 if len(rows) > 100 else None,
    }


class SupportCase(SaaSModel):
    category: Literal["support", "billing", "security", "closure"]
    message: str = Field(min_length=1, max_length=4000)


@router.post("/orgs/{org}/support", status_code=201)
def support(org: str, body: SupportCase, *, user: User, conn: Connection):
    org = customer(conn, user, org)
    identity = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO saas_support(id,org_id,subject,category,message) VALUES (%s,%s,%s,%s,%s)",
        (identity, org, user, body.category, body.message),
    )
    record(conn, org, user, "support.requested", identity)
    return {"id": identity, "external_communication": False}


@router.get("/orgs/{org}/support")
def cases(
    org: str, offset: int = Query(0, ge=0, le=100000), *, user: User, conn: Connection
):
    org = customer(conn, user, org)
    rows = conn.execute(
        "SELECT id,category,message,status,response,created_at FROM saas_support WHERE org_id=%s ORDER BY created_at DESC,id LIMIT 101 OFFSET %s",
        (org, offset),
    ).fetchall()
    return {
        "items": [
            dict(
                zip(
                    ["id", "category", "message", "status", "response", "at"],
                    [str(r[0]), *r[1:]],
                    strict=True,
                )
            )
            for r in rows[:100]
        ],
        "next_offset": offset + 100 if len(rows) > 100 else None,
    }


EXPORTS = {
    "applications": "SELECT row_to_json(a) FROM applications a WHERE org_id=%s ORDER BY id LIMIT 101 OFFSET %s",
    "memberships": "SELECT row_to_json(m) FROM memberships m WHERE org_id=%s ORDER BY subject LIMIT 101 OFFSET %s",
    "policies": "SELECT row_to_json(p) FROM policy_drafts p WHERE org_id=%s ORDER BY id LIMIT 101 OFFSET %s",
    "runs": "SELECT r.body FROM appsec_runs r JOIN hosted_runs h ON h.history_id=r.id JOIN repositories repo ON repo.id=h.repo_id JOIN applications a ON a.id=repo.app_id WHERE a.org_id=%s ORDER BY r.id LIMIT 101 OFFSET %s",
    "evidence": "SELECT row_to_json(e) FROM compliance_evidence e WHERE org_id=%s ORDER BY id LIMIT 101 OFFSET %s",
    "assessments": "SELECT row_to_json(a) FROM compliance_assessments a WHERE org_id=%s ORDER BY id LIMIT 101 OFFSET %s",
    "audit": "SELECT row_to_json(a) FROM audit_events a WHERE org_id=%s ORDER BY id LIMIT 101 OFFSET %s",
    "usage": "SELECT row_to_json(u) FROM saas_usage u WHERE org_id=%s ORDER BY metric,event_key LIMIT 101 OFFSET %s",
}


@router.get("/orgs/{org}/export")
def export(
    org: str,
    section: Literal[
        "applications",
        "memberships",
        "policies",
        "runs",
        "evidence",
        "assessments",
        "audit",
        "usage",
    ],
    offset: int = Query(0, ge=0, le=1000000),
    *,
    user: User,
    conn: Connection,
):
    org = customer(conn, user, org)
    rows = conn.execute(EXPORTS[section], (org, offset)).fetchall()
    record(conn, org, user, "tenant.exported", org, count=min(len(rows), 100))
    return {
        "organization": org,
        "section": section,
        "items": [r[0] for r in rows[:100]],
        "next_offset": offset + 100 if len(rows) > 100 else None,
        "excludes": "credentials and object bodies; approved evidence objects remain available through existing evidence export API",
    }


@router.get("/platform")
def platform_overview(
    offset: int = Query(0, ge=0, le=100000), *, user: User, conn: Connection
):
    platform(conn, user)
    tenants = conn.execute(
        "SELECT t.org_id,o.name,t.lifecycle,t.plan_key,t.payment_status FROM saas_tenants t JOIN organizations o ON o.id=t.org_id ORDER BY t.created_at DESC,t.org_id LIMIT 101 OFFSET %s",
        (offset,),
    ).fetchall()
    record(conn, None, user, "platform.overview_read", "saas")
    return {
        "tenants": [
            dict(
                zip(
                    ["id", "name", "lifecycle", "plan", "payment_status"],
                    [str(r[0]), *r[1:]],
                    strict=True,
                )
            )
            for r in tenants[:100]
        ],
        "next_offset": offset + 100 if len(tenants) > 100 else None,
        "usage": [
            {"metric": r[0], "amount": r[1]}
            for r in conn.execute(
                "SELECT metric,sum(amount) FROM saas_usage WHERE period=%s GROUP BY metric",
                (saas.period(saas.instant()),),
            ).fetchall()
        ],
        "jobs": [
            {"status": r[0], "count": r[1]}
            for r in conn.execute(
                "SELECT status,count(*) FROM reliable_jobs GROUP BY status"
            ).fetchall()
        ],
        "database": "reachable",
        "support": [
            {"id": str(r[0]), "org": str(r[1]), "category": r[2], "status": r[3]}
            for r in conn.execute(
                "SELECT id,org_id,category,status FROM saas_support WHERE status<>'closed' ORDER BY created_at LIMIT 100"
            ).fetchall()
        ],
        "incidents": [
            {"id": str(r[0]), "title": r[1], "status": r[2]}
            for r in conn.execute(
                "SELECT id,title,status FROM saas_incidents ORDER BY created_at DESC LIMIT 100"
            ).fetchall()
        ],
    }


class TenantAction(SaaSModel):
    lifecycle: Literal["active", "suspended", "closed"]
    reason: str = Field(min_length=1, max_length=1000)


@router.get("/platform/tenants/{org}")
def platform_tenant(org: str, *, user: User, conn: Connection):
    platform(conn, user)
    org = identifier(org)
    row = conn.execute(
        "SELECT o.name,t.lifecycle,t.plan_key,t.plan_revision,t.payment_status,t.trial_end,t.retention_days,t.settings,t.created_at,t.closure_requested_at,t.subscription_id FROM saas_tenants t JOIN organizations o ON o.id=t.org_id WHERE t.org_id=%s",
        (org,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "tenant unavailable")
    value = dict(
        zip(
            [
                "name",
                "lifecycle",
                "plan",
                "plan_revision",
                "payment_status",
                "trial_end",
                "retention_days",
                "settings",
                "created_at",
                "closure_requested_at",
                "subscription_id",
            ],
            row,
            strict=True,
        )
    )
    value["entitlements"] = plan(conn, row[2], row[3]).entitlements.model_dump()
    period = saas.period(saas.instant())
    value["usage"] = {
        "period": period,
        "counters": {m: saas.usage(conn, org, m, period) for m in sorted(saas.COUNTERS)},
        "gauges": {m: saas.usage(conn, org, m, period) for m in saas.GAUGES},
    }
    value["invoices"] = [
        dict(zip(["id", "status", "amount_minor", "currency", "at"], r, strict=True))
        for r in conn.execute(
            "SELECT id,status,amount_minor,currency,updated_at FROM saas_invoices WHERE org_id=%s ORDER BY updated_at DESC,id LIMIT 20",
            (org,),
        ).fetchall()
    ]
    value["support_open"] = conn.execute(
        "SELECT count(*) FROM saas_support WHERE org_id=%s AND status<>'closed'", (org,)
    ).fetchone()[0]
    record(conn, org, user, "platform.tenant_read", org)
    return value


@router.get("/platform/usage")
def platform_usage(
    period: str | None = Query(None, pattern=r"^[0-9]{4}-(0[1-9]|1[0-2])$"),
    *,
    user: User,
    conn: Connection,
):
    platform(conn, user)
    period = period or saas.period(saas.instant())
    rows = conn.execute(
        "SELECT metric,sum(amount),count(DISTINCT org_id) FROM saas_usage WHERE period=%s GROUP BY metric ORDER BY metric",
        (period,),
    ).fetchall()
    tenants = conn.execute(
        "SELECT plan_key,count(*) FROM saas_tenants GROUP BY plan_key ORDER BY plan_key"
    ).fetchall()
    return {
        "period": period,
        "metrics": [
            {"metric": r[0], "amount": r[1], "organizations": r[2]} for r in rows
        ],
        "tenants_by_plan": [{"plan": r[0], "count": r[1]} for r in tenants],
    }


@router.get("/platform/jobs")
def platform_jobs(
    offset: int = Query(0, ge=0, le=100000), *, user: User, conn: Connection
):
    platform(conn, user)
    rows = conn.execute(
        "SELECT id,status,attempts,max_attempts,environment,error_code,created_at FROM reliable_jobs ORDER BY created_at DESC,id LIMIT 101 OFFSET %s",
        (offset,),
    ).fetchall()
    return {
        "items": [
            dict(
                zip(
                    [
                        "id",
                        "status",
                        "attempts",
                        "max_attempts",
                        "environment",
                        "error_code",
                        "at",
                    ],
                    [str(r[0]), *r[1:]],
                    strict=True,
                )
            )
            for r in rows[:100]
        ],
        "next_offset": offset + 100 if len(rows) > 100 else None,
    }


@router.get("/platform/incidents")
def platform_incidents(*, user: User, conn: Connection):
    platform(conn, user)
    return [
        {"id": str(r[0]), "title": r[1], "status": r[2], "created_at": r[3]}
        for r in conn.execute(
            "SELECT id,title,status,created_at FROM saas_incidents ORDER BY created_at DESC LIMIT 100"
        ).fetchall()
    ]


@router.put("/platform/tenants/{org}")
def lifecycle(org: str, body: TenantAction, *, user: User, conn: Connection):
    platform(conn, user)
    org = identifier(org)
    saas.tenant(conn, org, True)
    if (
        body.lifecycle == "closed"
        and not conn.execute(
            "SELECT 1 FROM saas_tenants WHERE org_id=%s AND closure_requested_at IS NOT NULL",
            (org,),
        ).fetchone()
    ):
        raise HTTPException(409, "customer closure request required")
    conn.execute(
        "UPDATE saas_tenants SET lifecycle=%s WHERE org_id=%s", (body.lifecycle, org)
    )
    record(conn, org, user, "platform.tenant_state_changed", org, status=body.lifecycle)
    return {"lifecycle": body.lifecycle, "data_deleted": False}


@router.post("/platform/tenants/{org}/provision")
def enroll(org: str, body: Workspace, *, user: User, conn: Connection):
    platform(conn, user)
    org = identifier(org)
    if not conn.execute(
        "SELECT id FROM organizations WHERE id=%s FOR UPDATE", (org,)
    ).fetchone():
        raise HTTPException(404, "organization unavailable")
    if conn.execute("SELECT 1 FROM saas_tenants WHERE org_id=%s", (org,)).fetchone():
        raise HTTPException(409, "already provisioned")
    provision(conn, org, user, plan(conn, "community"), body.name)
    return {"provisioned": True}


@router.post("/platform/plans", status_code=201)
def publish_plan(body: saas.Plan, *, user: User, conn: Connection):
    platform(conn, user)
    conn.execute(
        "INSERT INTO saas_plans(key,revision,body) VALUES (%s,%s,%s)",
        (body.key, body.revision, Jsonb(body.model_dump())),
    )
    record(conn, None, user, "platform.plan_created", body.key, version=body.revision)
    return {
        "key": body.key,
        "revision": body.revision,
        "affects_existing_subscriptions": False,
    }


class CaseReview(SaaSModel):
    status: Literal["open", "investigating", "closed"]
    response: str = Field(min_length=1, max_length=4000)


@router.put("/platform/support/{case}")
def case_review(case: str, body: CaseReview, *, user: User, conn: Connection):
    platform(conn, user)
    row = conn.execute(
        "UPDATE saas_support SET status=%s,response=%s WHERE id=%s RETURNING org_id",
        (body.status, body.response, identifier(case)),
    ).fetchone()
    if not row:
        raise HTTPException(404, "support case unavailable")
    record(conn, row[0], user, "support.reviewed", case, status=body.status)
    return {"status": body.status, "external_communication": False}


class Incident(SaaSModel):
    title: str = Field(min_length=1, max_length=200)
    status: Literal["investigating", "identified", "resolved"]


@router.post("/platform/incidents", status_code=201)
def incident(body: Incident, *, user: User, conn: Connection):
    platform(conn, user)
    identity = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO saas_incidents VALUES (%s,%s,%s,%s,now())",
        (identity, body.title, body.status, user),
    )
    record(conn, None, user, "platform.incident_created", identity, status=body.status)
    return {"id": identity}
