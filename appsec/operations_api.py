"""Authorized operational APIs. Metrics contain no tenant data, and require a platform admin."""

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse

from .audit import record
from .config import current_settings
from .core import fields
from .hosted import access, credential, db, identifier, repository, subject
from .iam import platform_admin
from .milestone2 import instant
from .telemetry import exposition

User = Annotated[str, Depends(subject)]
Connection = Annotated[Any, Depends(db)]
router = APIRouter()


def require_platform(conn, user):
    if not platform_admin(conn, user):
        raise HTTPException(403, "platform administrator required")


@router.get("/api/v1/orgs/{org}/audit")
@router.get("/api/v1/orgs/{org}/audit/export")
def audit_history(
    org: str,
    event: str | None = Query(None, max_length=100, pattern=r"^[a-z_.]+$"),
    after: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    *,
    user: User,
    conn: Connection,
):
    org = identifier(org)
    access(conn, user, org)
    rows = conn.execute(
        "SELECT id,actor,event,resource,correlation_id,created_at,details,previous_ref,new_ref,outcome FROM audit_events WHERE org_id=%s AND id>%s AND (%s::text IS NULL OR event=%s) ORDER BY id LIMIT %s",
        (org, after, event, event, limit + 1),
    ).fetchall()
    return {
        "items": [
            {
                "id": r[0],
                "actor": r[1],
                "event": r[2],
                "resource": r[3],
                "correlation_id": r[4],
                "at": r[5].isoformat(),
                "details": r[6],
                "previous_ref": r[7], "new_ref": r[8], "outcome": r[9],
            }
            for r in rows[:limit]
        ],
        "next": rows[limit - 1][0] if len(rows) > limit else None,
    }


@router.get("/api/v1/repositories/{repo}/jobs")
def jobs(
    repo: str,
    offset: int = Query(0, ge=0, le=10000),
    limit: int = Query(50, ge=1, le=200),
    *,
    user: User,
    conn: Connection,
):
    repo = identifier(repo)
    repository(conn, user, repo, "manage")
    rows = conn.execute(
        "SELECT id,environment,status,attempts,max_attempts,cancel_requested,error_code,created_at FROM reliable_jobs WHERE repo_id=%s ORDER BY created_at DESC,id LIMIT %s OFFSET %s",
        (repo, limit, offset),
    ).fetchall()
    return [
        {
            "id": str(r[0]),
            "environment": r[1],
            "status": r[2],
            "attempts": r[3],
            "max_attempts": r[4],
            "cancel_requested": r[5],
            "error_code": r[6],
            "created_at": r[7].isoformat(),
        }
        for r in rows
    ]


@router.post("/api/v1/repositories/{repo}/jobs/{job}/cancel")
def cancel(repo: str, job: str, *, user: User, conn: Connection):
    repo = identifier(repo)
    job = identifier(job)
    org, _ = repository(conn, user, repo, "manage")
    row = conn.execute(
        "SELECT status FROM reliable_jobs WHERE id=%s AND repo_id=%s FOR UPDATE",
        (job, repo),
    ).fetchone()
    if not row:
        raise HTTPException(404, "job unavailable")
    if row[0] in ("succeeded", "dead"):
        raise HTTPException(409, "terminal job cannot be cancelled")
    conn.execute(
        "UPDATE reliable_jobs SET cancel_requested=true,status=CASE WHEN status='running' THEN status ELSE 'cancelled' END,finished_at=CASE WHEN status='running' THEN finished_at ELSE now() END WHERE id=%s",
        (job,),
    )
    record(conn, org, user, "job.cancel_requested", job)
    return {"cancel_requested": True}


@router.post("/api/v1/repositories/{repo}/jobs/{job}/retry")
def retry(repo: str, job: str, *, user: User, conn: Connection):
    repo = identifier(repo)
    job = identifier(job)
    org, _ = repository(conn, user, repo, "manage")
    row = conn.execute(
        "SELECT status FROM reliable_jobs WHERE id=%s AND repo_id=%s FOR UPDATE",
        (job, repo),
    ).fetchone()
    if not row:
        raise HTTPException(404, "job unavailable")
    if row[0] not in ("dead", "cancelled"):
        raise HTTPException(409, "only dead/cancelled jobs can be retried")
    conn.execute(
        "UPDATE reliable_jobs SET status='queued',attempts=0,cancel_requested=false,available_at=now(),finished_at=NULL,lease_until=NULL,lease_token=NULL WHERE id=%s",
        (job,),
    )
    record(conn, org, user, "job.retried", job)
    return {"queued": True}


@router.get("/api/v1/operations/workers")
def workers(*, user: User, conn: Connection):
    require_platform(conn, user)
    rows = conn.execute(
        "SELECT id,last_seen,active_job,last_seen>now()-(%s * interval '1 second') FROM worker_heartbeats ORDER BY last_seen DESC LIMIT 100",
        (current_settings().worker_stale_seconds,),
    ).fetchall()
    return [
        {
            "id": str(r[0]),
            "last_seen": r[1].isoformat(),
            "active_job": str(r[2]) if r[2] else None,
            "healthy": r[3],
        }
        for r in rows
    ]


@router.get("/api/v1/operations/metrics", response_class=PlainTextResponse)
def metrics(*, user: User, conn: Connection):
    require_platform(conn, user)
    output = exposition()
    for name, value in conn.execute(
        "SELECT name,value FROM operation_counters"
    ).fetchall():
        output += name + " " + str(value) + "\n"
    for status, count in conn.execute(
        "SELECT status,count(*) FROM reliable_jobs GROUP BY status"
    ).fetchall():
        output += f'appsec_jobs_current{{status="{status}"}} {count}\n'
    healthy = conn.execute(
        "SELECT count(*) FROM worker_heartbeats WHERE last_seen>now()-(%s * interval '1 second')",
        (current_settings().worker_stale_seconds,),
    ).fetchone()[0]
    output += "appsec_workers_healthy " + str(healthy) + "\n"
    return output


@router.post("/api/v1/repositories/{repo}/service-identities", status_code=201)
def service_identity(repo: str, body: dict, *, user: User, conn: Connection):
    fields(body, ["name", "expires_at"], "service identity")
    import re

    if type(body["name"]) is not str or not re.fullmatch(
        r"[A-Za-z0-9_.-]{1,64}", body["name"]
    ):
        raise HTTPException(422, "invalid service identity name")
    expires = instant(body["expires_at"])
    if expires <= datetime.now(UTC):
        raise HTTPException(422, "expiry must be in the future")
    created = credential(repo, user, conn)
    conn.execute(
        "UPDATE ci_credentials SET name=%s,expires_at=%s WHERE id=%s",
        (body["name"], expires, created["id"]),
    )
    return dict(
        created,
        expires_at=expires.isoformat(),
        scope="evaluation:upload",
        repository_id=repo,
    )


@router.get("/api/v1/repositories/{repo}/run-history")
def run_history(
    repo: str,
    cursor: str | None = None,
    gate: str | None = Query(None, pattern="^(allow|block)$"),
    limit: int = Query(20, ge=1, le=200),
    *,
    user: User,
    conn: Connection,
):
    from .pagination import decode, encode

    repo = identifier(repo)
    repository(conn, user, repo)
    where = ["repo_id=%s"]
    params = [repo]
    if gate:
        where.append("gate=%s")
        params.append(gate)
    if cursor:
        at, rid = decode(cursor)
        where.append("(evaluated_at<%s OR (evaluated_at=%s AND external_id>%s))")
        params.extend([at, at, rid])
    rows = conn.execute(
        "SELECT external_id,commit_sha,gate,evaluated_at FROM hosted_run_summaries WHERE "
        + " AND ".join(where)
        + " ORDER BY evaluated_at DESC,external_id LIMIT %s",
        (*params, limit + 1),
    ).fetchall()
    return {
        "items": [
            {
                "run_id": r[0],
                "commit": r[1],
                "gate": r[2],
                "evaluated_at": r[3].isoformat(),
            }
            for r in rows[:limit]
        ],
        "next": encode(rows[limit - 1][3], rows[limit - 1][0])
        if len(rows) > limit
        else None,
    }


@router.get("/api/v1/repositories/{repo}/posture/{environment}/timeline")
def timeline(
    repo: str,
    environment: str,
    after: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=200),
    *,
    user: User,
    conn: Connection,
):
    repo = identifier(repo)
    repository(conn, user, repo)
    rows = conn.execute(
        "SELECT body FROM posture_timeline WHERE repo_id=%s AND environment=%s AND sequence>%s ORDER BY sequence LIMIT %s",
        (repo, environment, after, limit + 1),
    ).fetchall()
    return {
        "items": [r[0] for r in rows[:limit]],
        "next": rows[limit - 1][0]["sequence"] if len(rows) > limit else None,
    }


@router.get("/api/v1/operations/audit")
def platform_audit(
    after: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    *,
    user: User,
    conn: Connection,
):
    require_platform(conn, user)
    rows = conn.execute(
        "SELECT id,org_id,actor,event,resource,correlation_id,details FROM audit_events WHERE id>%s ORDER BY id LIMIT %s",
        (after, limit + 1),
    ).fetchall()
    return {
        "items": [
            {
                "id": r[0],
                "organization_id": str(r[1]) if r[1] else None,
                "actor": r[2],
                "event": r[3],
                "resource": r[4],
                "correlation_id": r[5],
                "details": r[6],
            }
            for r in rows[:limit]
        ],
        "next": rows[limit - 1][0] if len(rows) > limit else None,
    }


@router.get("/api/v1/repositories/{repo}/service-identities")
def list_service_identities(
    repo: str,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=10000),
    *,
    user: User,
    conn: Connection,
):
    repo = identifier(repo)
    repository(conn, user, repo, "manage")
    rows = conn.execute(
        "SELECT id,name,expires_at,revoked_at FROM ci_credentials WHERE repo_id=%s ORDER BY created_at DESC,id LIMIT %s OFFSET %s",
        (repo, limit, offset),
    ).fetchall()
    return [
        {
            "id": str(r[0]),
            "name": r[1],
            "expires_at": r[2].isoformat() if r[2] else None,
            "revoked": r[3] is not None,
            "scope": "evaluation:upload",
            "repository_id": repo,
        }
        for r in rows
    ]
