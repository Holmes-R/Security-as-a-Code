"""Organization-scoped imports; no cloud write APIs or credential-bearing payloads."""

import csv
import io
import json
import os
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Response
from psycopg.types.json import Jsonb
from pydantic import Field, ValidationError

from . import cloud
from .administration_api import Connection, User, access, identifier
from .audit import record
from .core import canonical
from .enterprise import HTTPTransport, ProviderError

router = APIRouter(prefix="/api/v1/orgs/{org}/cloud")


class CloudAccount(cloud.Strict):
    provider: cloud.Provider
    account: str = Field(pattern=r"^[A-Za-z0-9_.:@/-]{1,200}$")
    owner: str = Field(pattern=r"^[A-Za-z0-9_.@-]{1,100}$")
    environment: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,80}$")
    region: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,80}$")
    categories: list[cloud.Category] = Field(min_length=1, max_length=10)
    freshness_hours: int = Field(default=24, ge=1, le=8760)
    integration_key: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.-]{1,80}$")


def scope(conn, user, org, permission="read"):
    org = identifier(org)
    access(conn, user, org, permission)
    return org


def account_row(conn, user, org, account, permission="read", lock=False):
    org = scope(conn, user, org, permission)
    row = conn.execute(
        "SELECT provider,account,environment,preferences,integration_key FROM cloud_accounts WHERE id=%s AND org_id=%s"
        + (" FOR UPDATE" if lock else ""),
        (identifier(account), org),
    ).fetchone()
    if not row:
        raise HTTPException(404, "cloud account unavailable")
    # Accounts can include application-bound IaC reports. Recheck all such scopes
    # on every detail/read/write; never expose a restricted report through exports.
    from .hosted import repository

    linked = conn.execute(
        "SELECT DISTINCT body->'iac'->>'repository_id' FROM cloud_snapshots WHERE account_id=%s AND body->'iac'->>'repository_id' IS NOT NULL",
        (account,),
    ).fetchall()
    for (repo,) in linked:
        repository(conn, user, identifier(repo), "read")
    return row


def load(conn, table, account, identity):
    # Table is selected by server call sites, never user input.
    row = conn.execute(
        f"SELECT body FROM {table} WHERE id=%s AND account_id=%s",
        (identifier(identity), identifier(account)),
    ).fetchone()
    if not row:
        raise HTTPException(404, "cloud record unavailable")
    return row[0]


def configured(key, org, provider, account):
    path = os.environ.get("APPSEC_CLOUD_REGISTRY")
    try:
        entry = json.loads(Path(path).read_text()).get(key) if path else None
    except (OSError, ValueError):
        raise HTTPException(503, "cloud registry unavailable") from None
    if not entry or (
        entry.get("organization"),
        entry.get("provider"),
        entry.get("account"),
    ) != (org, provider, account):
        raise HTTPException(422, "approved cloud integration unavailable")
    return entry


@router.get("/catalog")
def catalog(org: str, *, user: User, conn: Connection):
    scope(conn, user, org)
    return [
        {
            "id": key,
            "description": value,
            "evidence_type": "cloud.snapshot.v1",
            "scope": "exported-resource",
            "live_modification": False,
        }
        for key, value in cloud.CATEGORIES.items()
    ]


@router.post("/accounts", status_code=201)
def register(org: str, body: CloudAccount, *, user: User, conn: Connection):
    org = scope(conn, user, org, "manage")
    if body.integration_key:
        configured(body.integration_key, org, body.provider, body.account)
    identity = str(uuid.uuid4())
    # CloudAccount uniqueness is serialized; duplicate registrations return a conflict.
    conn.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
        (org + ":" + body.provider + ":" + body.account + ":" + body.environment,),
    )
    existing = conn.execute(
        "SELECT id FROM cloud_accounts WHERE org_id=%s AND provider=%s AND account=%s AND environment=%s",
        (org, body.provider, body.account, body.environment),
    ).fetchone()
    if existing:
        raise HTTPException(409, "account already registered")
    conn.execute(
        "INSERT INTO cloud_accounts(id,org_id,provider,account,owner,environment,region,preferences,integration_key) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
        (
            identity,
            org,
            body.provider,
            body.account,
            body.owner,
            body.environment,
            body.region,
            Jsonb(
                {"categories": body.categories, "freshness_hours": body.freshness_hours}
            ),
            body.integration_key,
        ),
    )
    record(conn, org, user, "cloud.account_registered", identity)
    return {"id": identity}


@router.get("/accounts")
def accounts(
    org: str,
    offset: int = Query(0, ge=0, le=100000),
    environment: str | None = None,
    *,
    user: User,
    conn: Connection,
):
    org = scope(conn, user, org)
    rows = conn.execute(
        "SELECT id,provider,account,owner,environment,region,status,last_sync,preferences FROM cloud_accounts WHERE org_id=%s AND (%s::text IS NULL OR environment=%s) ORDER BY id LIMIT 51 OFFSET %s",
        (org, environment, environment, offset),
    ).fetchall()
    return {
        "items": [
            dict(
                zip(
                    [
                        "id",
                        "provider",
                        "account",
                        "owner",
                        "environment",
                        "region",
                        "status",
                        "last_sync",
                        "preferences",
                    ],
                    [str(r[0]), *r[1:]],
                    strict=True,
                )
            )
            for r in rows[:50]
        ],
        "next": offset + 50 if len(rows) > 50 else None,
    }


@router.post("/accounts/{account}/snapshots", status_code=201)
def ingest(
    org: str, account: str, body: cloud.Snapshot, *, user: User, conn: Connection
):
    org = identifier(org)
    row = account_row(conn, user, org, account, "manage", True)
    if (body.provider, body.account, body.environment) != row[:3]:
        raise HTTPException(422, "snapshot account mismatch")
    if not set(body.categories) <= set(row[3]["categories"]):
        raise HTTPException(422, "unapproved collection category")
    if (body.expires_at - body.collected_at).total_seconds() > row[3][
        "freshness_hours"
    ] * 3600:
        raise HTTPException(422, "snapshot exceeds account freshness limit")
    if body.collected_at > cloud.now():
        raise HTTPException(422, "future collection timestamp")
    if body.iac:
        from .hosted import repository

        actual, _ = repository(conn, user, identifier(body.iac.repository_id), "manage")
        linked = conn.execute(
            "SELECT app_id FROM repositories WHERE id=%s",
            (identifier(body.iac.repository_id),),
        ).fetchone()
        if (
            str(actual) != org
            or not linked
            or str(linked[0]) != body.iac.application_id
        ):
            raise HTTPException(404, "IaC association unavailable")
    old = conn.execute(
        "SELECT id,integrity FROM cloud_snapshots WHERE account_id=%s AND snapshot_key=%s",
        (account, body.snapshot_id),
    ).fetchone()
    if old:
        if old[1] != body.integrity:
            raise HTTPException(409, "snapshot identity conflict")
        return {"id": str(old[0]), "duplicate": True}
    from .saas import storage

    storage(conn,org,"cloud:"+account+":"+body.snapshot_id,body.model_dump_json().encode())
    identity = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO cloud_snapshots(id,account_id,snapshot_key,integrity,body,actor) VALUES (%s,%s,%s,%s,%s,%s)",
        (
            identity,
            account,
            body.snapshot_id,
            body.integrity,
            Jsonb(body.model_dump(mode="json")),
            user,
        ),
    )
    conn.execute(
        "UPDATE cloud_accounts SET last_sync=now(),status=%s WHERE id=%s",
        (
            "collection_unavailable" if body.status == "unavailable" else body.status,
            account,
        ),
    )
    record(conn, org, user, "cloud.evidence_imported", identity, status=body.status)
    return {"id": identity, "duplicate": False}


@router.post("/accounts/{account}/collect")
def collect(org: str, account: str, *, user: User, conn: Connection):
    row = account_row(conn, user, org, account, "manage", True)
    entry = configured(row[4], org, row[0], row[1])
    try:
        if entry.get("mode") == "mock":
            body = Path(entry["fixture"]).read_bytes()
        elif (
            entry.get("mode") == "gateway"
            and os.environ.get("APPSEC_ENABLE_CLOUD_COLLECTION") == "true"
        ):
            body = canonical(
                HTTPTransport(entry["url"], entry["credential_reference"]).request(
                    "GET", "/snapshot"
                )
            )
        else:
            raise ProviderError("collection_not_enabled")
        snapshot = cloud.Snapshot.model_validate_json(body)
    except (ProviderError, OSError, ValueError, KeyError, ValidationError):
        # Persist a failed collection rather than silently retaining healthy status.
        at = cloud.now()
        snapshot = cloud.seal(
            {
                "version": 1,
                "snapshot_id": str(uuid.uuid4()),
                "provider": row[0],
                "account": row[1],
                "environment": row[2],
                "scope": entry.get("scope", "account"),
                "categories": row[3]["categories"],
                "collected_at": at.isoformat(),
                "expires_at": (at + timedelta(hours=1)).isoformat(),
                "source": "configuration_export",
                "collector_version": "gateway-1",
                "status": "unavailable",
                "full_inventory": False,
                "resources": [],
            }
        )
    return ingest(org, account, snapshot, user=user, conn=conn)


@router.post("/accounts/{account}/policies", status_code=201)
def policy(org: str, account: str, body: cloud.Policy, *, user: User, conn: Connection):
    account_row(conn, user, org, account, "manage", True)
    old = conn.execute(
        "SELECT id,body FROM cloud_policies WHERE account_id=%s AND policy_key=%s AND revision=%s",
        (account, body.policy_id, body.revision),
    ).fetchone()
    value = body.model_dump(mode="json")
    if old:
        if old[1] != value:
            raise HTTPException(409, "policy version conflict")
        return {"id": str(old[0])}
    identity = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO cloud_policies(id,account_id,policy_key,revision,body,actor) VALUES (%s,%s,%s,%s,%s,%s)",
        (identity, account, body.policy_id, body.revision, Jsonb(value), user),
    )
    record(conn, org, user, "cloud.policy_created", identity)
    return {"id": identity}


class CloudEvaluation(cloud.Strict):
    snapshot_id: str
    policy_id: str


@router.post("/accounts/{account}/evaluations", status_code=201)
def evaluate(
    org: str, account: str, body: CloudEvaluation, *, user: User, conn: Connection
):
    account_row(conn, user, org, account, "request")
    snapshot = cloud.Snapshot.model_validate_json(
        canonical(load(conn, "cloud_snapshots", account, body.snapshot_id))
    )
    requirement = cloud.Policy.model_validate(
        load(conn, "cloud_policies", account, body.policy_id)
    )
    result = cloud.evaluate(snapshot, requirement, cloud.now())
    identity = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO cloud_evaluations(id,account_id,snapshot_id,policy_id,body) VALUES (%s,%s,%s,%s,%s)",
        (identity, account, body.snapshot_id, body.policy_id, Jsonb(result)),
    )
    record(conn, org, user, "cloud.evaluated", identity, status=result["outcome"])
    return {"id": identity, **result}


@router.get("/accounts/{account}/history")
def history(
    org: str,
    account: str,
    kind: Literal[
        "snapshots", "policies", "evaluations", "baselines", "changes", "mappings"
    ] = "snapshots",
    offset: int = Query(0, ge=0, le=100000),
    *,
    user: User,
    conn: Connection,
):
    account_row(conn, user, org, account)
    rows = conn.execute(
        f"SELECT row_to_json(t) FROM cloud_{kind} t WHERE account_id=%s ORDER BY created_at DESC,id LIMIT 51 OFFSET %s",
        (account, offset),
    ).fetchall()
    return {
        "items": [r[0] for r in rows[:50]],
        "next": offset + 50 if len(rows) > 50 else None,
    }


@router.get("/accounts/{account}/report")
def report(
    org: str,
    account: str,
    evaluation_id: str,
    format: Literal["json", "csv"] = "json",
    *,
    user: User,
    conn: Connection,
):
    account_row(conn, user, org, account)
    result = load(conn, "cloud_evaluations", account, evaluation_id)
    if format == "json":
        return result
    stream = io.StringIO()
    writer = csv.writer(stream)
    writer.writerow(
        ["resource", "category", "decision", "basis", "reason", "evidence_ref"]
    )
    for r in result["results"]:
        writer.writerow(
            [
                ("'" + str(v)) if str(v).startswith(("=", "+", "-", "@")) else v
                for v in (
                    r[k]
                    for k in [
                        "resource",
                        "category",
                        "decision",
                        "basis",
                        "reason",
                        "evidence_ref",
                    ]
                )
            ]
        )
    return Response(stream.getvalue(), media_type="text/csv")


class CloudBaseline(cloud.Strict):
    evaluation_id: str


@router.post("/accounts/{account}/baselines", status_code=201)
def baseline(
    org: str, account: str, body: CloudBaseline, *, user: User, conn: Connection
):
    account_row(conn, user, org, account, "approve")
    result = load(conn, "cloud_evaluations", account, body.evaluation_id)
    if result["outcome"] != "satisfied":
        raise HTTPException(409, "baseline requires passing evaluation")
    identity = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO cloud_baselines(id,account_id,evaluation_id,approver) VALUES (%s,%s,%s,%s)",
        (identity, account, body.evaluation_id, user),
    )
    record(
        conn, org, user, "cloud.baseline_approved", identity, new_ref=body.evaluation_id
    )
    return {"id": identity}


class CloudComparison(cloud.Strict):
    baseline_id: str
    evaluation_id: str


@router.post("/accounts/{account}/compare")
def compare(
    org: str, account: str, body: CloudComparison, *, user: User, conn: Connection
):
    account_row(conn, user, org, account)
    row = conn.execute(
        "SELECT evaluation_id FROM cloud_baselines WHERE id=%s AND account_id=%s",
        (identifier(body.baseline_id), account),
    ).fetchone()
    if not row:
        raise HTTPException(404, "baseline unavailable")
    pairs = []
    for eid in (str(row[0]), body.evaluation_id):
        r = conn.execute(
            "SELECT snapshot_id,policy_id FROM cloud_evaluations WHERE id=%s AND account_id=%s",
            (identifier(eid), account),
        ).fetchone()
        if not r:
            raise HTTPException(404, "evaluation unavailable")
        pairs.append(
            (
                cloud.Snapshot.model_validate_json(
                    canonical(load(conn, "cloud_snapshots", account, str(r[0])))
                ),
                cloud.Policy.model_validate(
                    load(conn, "cloud_policies", account, str(r[1]))
                ),
            )
        )
    try:
        return cloud.compare(
            pairs[0][0], pairs[1][0], pairs[0][1], pairs[1][1], cloud.now()
        )
    except ValueError:
        raise HTTPException(422, "incompatible comparison") from None


class CloudMapping(cloud.Strict):
    requirement_id: str
    category: cloud.Category
    justification: str = Field(min_length=1, max_length=2000)


@router.post("/accounts/{account}/mappings", status_code=201)
def mapping(
    org: str, account: str, body: CloudMapping, *, user: User, conn: Connection
):
    account_row(conn, user, org, account, "approve")
    if not conn.execute(
        "SELECT 1 FROM compliance_requirements WHERE org_id=%s AND id=%s",
        (org, identifier(body.requirement_id)),
    ).fetchone():
        raise HTTPException(404, "requirement unavailable")
    if not body.justification.strip():
        raise HTTPException(422, "mapping justification required")
    conn.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
        (account + ":" + body.requirement_id + ":" + body.category,),
    )
    if conn.execute(
        "SELECT 1 FROM cloud_mappings WHERE account_id=%s AND requirement_id=%s AND category=%s",
        (account, body.requirement_id, body.category),
    ).fetchone():
        raise HTTPException(409, "mapping already exists")
    identity = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO cloud_mappings(id,account_id,requirement_id,category,justification,reviewer) VALUES (%s,%s,%s,%s,%s,%s)",
        (
            identity,
            account,
            body.requirement_id,
            body.category,
            body.justification,
            user,
        ),
    )
    record(conn, org, user, "cloud.mapping_approved", identity)
    return {
        "id": identity,
        "coverage": "partial",
        "certification_status": "not_determined",
    }


class CloudChange(cloud.Strict):
    evaluation_id: str
    resource: str
    category: cloud.Category
    workflow_reference: str = Field(pattern=r"^[A-Za-z0-9_.:/-]{1,200}$")


@router.post("/accounts/{account}/changes", status_code=201)
def change(org: str, account: str, body: CloudChange, *, user: User, conn: Connection):
    account_row(conn, user, org, account, "request")
    result = load(conn, "cloud_evaluations", account, body.evaluation_id)
    finding = next(
        (
            r
            for r in result["results"]
            if r["resource"] == body.resource and r["category"] == body.category
        ),
        None,
    )
    if not finding or finding["decision"] != "fail":
        raise HTTPException(409, "change requires a failing result")
    identity = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO cloud_changes(id,account_id,evaluation_id,resource,category,requested_by,workflow_reference) VALUES (%s,%s,%s,%s,%s,%s,%s)",
        (
            identity,
            account,
            body.evaluation_id,
            body.resource,
            body.category,
            user,
            body.workflow_reference,
        ),
    )
    record(
        conn,
        org,
        user,
        "cloud.change_requested",
        identity,
        previous_ref=body.evaluation_id,
    )
    return {
        "id": identity,
        "recommendation": cloud.recommendation(finding),
        "state": "pending",
        "executes_cloud_writes": False,
    }


class CloudReview(cloud.Strict):
    approve: bool


@router.post("/accounts/{account}/changes/{change_id}/review")
def review(
    org: str,
    account: str,
    change_id: str,
    body: CloudReview,
    *,
    user: User,
    conn: Connection,
):
    account_row(conn, user, org, account, "approve")
    row = conn.execute(
        "SELECT requested_by,state FROM cloud_changes WHERE id=%s AND account_id=%s FOR UPDATE",
        (identifier(change_id), account),
    ).fetchone()
    if not row:
        raise HTTPException(404, "change unavailable")
    if row[0] == user or row[1] != "pending":
        raise HTTPException(409, "independent review of pending change required")
    state = "approved" if body.approve else "declined"
    conn.execute(
        "UPDATE cloud_changes SET state=%s,approver=%s,reviewed_at=now() WHERE id=%s",
        (state, user, change_id),
    )
    record(conn, org, user, "cloud.change_reviewed", change_id, status=state)
    return {"state": state, "executes_cloud_writes": False}


@router.post("/accounts/{account}/changes/{change_id}/verify")
def verify(
    org: str,
    account: str,
    change_id: str,
    body: CloudBaseline,
    *,
    user: User,
    conn: Connection,
):
    account_row(conn, user, org, account, "approve")
    row = conn.execute(
        "SELECT state,evaluation_id,resource,category,reviewed_at FROM cloud_changes WHERE id=%s AND account_id=%s FOR UPDATE",
        (identifier(change_id), account),
    ).fetchone()
    if not row or row[0] != "approved":
        raise HTTPException(409, "approved change required")
    before = load(conn, "cloud_evaluations", account, str(row[1]))
    after = load(conn, "cloud_evaluations", account, body.evaluation_id)
    # Re-evaluate fresh snapshot with the original immutable requirements at verification time.
    snaprow = conn.execute(
        "SELECT s.body FROM cloud_snapshots s JOIN cloud_evaluations e ON e.snapshot_id=s.id WHERE e.id=%s AND e.account_id=%s",
        (identifier(body.evaluation_id), account),
    ).fetchone()
    snapshot = cloud.Snapshot.model_validate_json(canonical(snaprow[0]))
    original = conn.execute(
        "SELECT s.body FROM cloud_snapshots s JOIN cloud_evaluations e ON e.snapshot_id=s.id WHERE e.id=%s AND e.account_id=%s",
        (row[1], account),
    ).fetchone()[0]
    original = cloud.Snapshot.model_validate_json(canonical(original))
    compatible = all(
        getattr(original, k) == getattr(snapshot, k)
        for k in ("provider", "account", "environment", "scope")
    ) and set(original.categories) == set(snapshot.categories)
    current = cloud.evaluate(
        snapshot, cloud.Policy.model_validate(before["policy"]), cloud.now()
    )
    passed = (
        compatible
        and after["policy_digest"] == before["policy_digest"]
        and snapshot.integrity != before["evidence_digest"]
        and row[4] is not None
        and snapshot.collected_at > max(row[4], datetime.fromisoformat(before["at"]))
        and any(
            r["resource"] == row[2]
            and r["category"] == row[3]
            and r["decision"] == "pass"
            for r in current["results"]
        )
    )
    if passed:
        conn.execute(
            "UPDATE cloud_changes SET state='verified',verification_id=%s WHERE id=%s",
            (body.evaluation_id, change_id),
        )
    record(
        conn,
        org,
        user,
        "cloud.change_verification",
        change_id,
        status="verified" if passed else "unknown_or_failed",
        new_ref=body.evaluation_id,
    )
    return {
        "state": "verified" if passed else "approved",
        "verification": current,
        "closed": passed,
    }


@router.get("/overview")
def overview(
    org: str,
    offset: int = Query(0, ge=0, le=100000),
    environment: str | None = None,
    *,
    user: User,
    conn: Connection,
):
    inventory = accounts(org, offset, environment, user=user, conn=conn)
    authorized = policies = fresh = pending = denominator = passing = 0
    for account in inventory["items"]:
        try:
            account_row(conn, user, org, account["id"])
        except HTTPException as error:
            if error.status_code in (403, 404):
                continue
            raise
        authorized += 1
        policies += bool(
            conn.execute(
                "SELECT 1 FROM cloud_policies WHERE account_id=%s LIMIT 1",
                (account["id"],),
            ).fetchone()
        )
        latest = conn.execute(
            "SELECT body FROM cloud_snapshots WHERE account_id=%s ORDER BY (body->>'collected_at')::timestamptz DESC,created_at DESC LIMIT 1",
            (account["id"],),
        ).fetchone()
        if latest:
            s = cloud.Snapshot.model_validate_json(canonical(latest[0]))
            fresh += (
                s.status == "complete" and s.collected_at <= cloud.now() < s.expires_at
            )
        result = conn.execute(
            "SELECT body FROM cloud_evaluations WHERE account_id=%s ORDER BY created_at DESC,id DESC LIMIT 1",
            (account["id"],),
        ).fetchone()
        if result:
            denominator += result[0]["coverage"]["denominator"]
            passing += result[0]["coverage"]["passing"]
        pending += conn.execute(
            "SELECT count(*) FROM cloud_changes WHERE account_id=%s AND state IN ('pending','approved')",
            (account["id"],),
        ).fetchone()[0]
    return {
        "scope": "authorized accounts on inventory page",
        "accounts": authorized,
        "configured_policy_accounts": policies,
        "policy_adoption_denominator": authorized,
        "fresh_complete_accounts": fresh,
        "freshness_denominator": authorized,
        "historical_passing_pairs": passing,
        "historical_evaluated_pairs": denominator,
        "outstanding_actions": pending,
        "next": inventory["next"],
    }
