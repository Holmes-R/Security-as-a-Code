"""Stable developer facade; domain operations remain in their existing services."""

import hashlib
import re
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Header, HTTPException, Query, Request
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

from .administration_api import Connection, User, access, identifier
from .audit import record
from .core import canonical, digest
from .policy_api import Source

router = APIRouter(prefix="/api/v1/developer")


class DeveloperPage(BaseModel):
    items: list[dict[str, Any]]
    next_offset: int | None
    limit: int


class DeveloperPolicyDraft(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    operation: Literal["policy_draft"]
    payload: Source


class DeveloperApplicationInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    name: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,100}$")
    repository: str = Field(min_length=1, max_length=250)


class DeveloperApplicationCommand(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    operation: Literal["application_register"]
    payload: DeveloperApplicationInput


DeveloperCommand = Annotated[
    DeveloperPolicyDraft | DeveloperApplicationCommand, Field(discriminator="operation")
]


@router.get("/lifecycle")
def lifecycle():
    return {
        "api": "1",
        "status": "stable",
        "plugin_abi": "1",
        "sdk": "0.1.0",
        "legacy_policy_publish": "deprecated; use reviewed policy workspace",
        "sunset": None,
    }


@router.get("/organizations", response_model=DeveloperPage)
def organizations(
    offset: int = Query(0, ge=0, le=10000),
    limit: int = Query(50, ge=1, le=100),
    *,
    user: User,
    conn: Connection,
):
    from . import iam

    if iam.platform_admin(conn, user):
        rows = conn.execute(
            "SELECT id,name,'platform_admin' FROM organizations ORDER BY name,id LIMIT %s OFFSET %s",
            (limit + 1, offset),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT o.id,o.name,m.role FROM organizations o JOIN memberships m ON m.org_id=o.id WHERE m.subject=%s ORDER BY o.name,o.id LIMIT %s OFFSET %s",
            (user, limit + 1, offset),
        ).fetchall()
    return DeveloperPage(
        items=[{"id": str(r[0]), "name": r[1], "role": r[2]} for r in rows[:limit]],
        next_offset=offset + limit if len(rows) > limit else None,
        limit=limit,
    )


@router.get("/orgs/{org}/applications", response_model=DeveloperPage)
def applications(
    org: str,
    offset: int = Query(0, ge=0, le=10000),
    limit: int = Query(50, ge=1, le=100),
    name: str | None = None,
    *,
    user: User,
    conn: Connection,
):
    # Filtering belongs in SQL before pagination; reuse the same restrictions as legacy list.
    from . import iam
    from .hosted import applications as list_apps

    org = identifier(org)
    role = access(conn, user, org)
    if name is None:
        rows = list_apps(org, user=user, conn=conn, offset=offset, limit=limit + 1)
    else:
        records = conn.execute(
            """SELECT a.id,a.name,r.id,r.identity,
            (SELECT count(*) FROM hosted_runs h WHERE h.repo_id=r.id)
            FROM applications a LEFT JOIN repositories r ON r.app_id=a.id
            WHERE a.org_id=%s AND a.name ILIKE %s AND
            (%s OR NOT EXISTS(SELECT 1 FROM application_restrictions ar WHERE ar.app_id=a.id AND ar.subject=%s AND NOT ('read'=ANY(ar.permissions))))
            ORDER BY a.name,a.id LIMIT %s OFFSET %s""",
            (
                org,
                "%" + name + "%",
                iam.allowed(role, "members"),
                user,
                limit + 1,
                offset,
            ),
        ).fetchall()
        rows = [
            {
                "id": str(r[0]),
                "name": r[1],
                "repository_id": str(r[2]) if r[2] else None,
                "repository": r[3],
                "run_count": r[4],
            }
            for r in records
        ]
    return DeveloperPage(
        items=rows[:limit],
        next_offset=offset + limit if len(rows) > limit else None,
        limit=limit,
    )


@router.get("/orgs/{org}/policy-versions", response_model=DeveloperPage)
def versions(
    org: str,
    offset: int = Query(0, ge=0, le=10000),
    state: Literal[
        "draft", "pending_review", "approved", "published", "deprecated", "archived"
    ]
    | None = None,
    *,
    user: User,
    conn: Connection,
):
    org = identifier(org)
    access(conn, user, org)
    rows = conn.execute(
        "SELECT id,policy_key,revision,state,edit_version,author,created_at FROM policy_drafts WHERE org_id=%s AND (%s::text IS NULL OR state=%s) ORDER BY created_at DESC,id LIMIT 51 OFFSET %s",
        (org, state, state, offset),
    ).fetchall()
    items = [
        {
            "id": str(r[0]),
            "policy_id": r[1],
            "revision": r[2],
            "state": r[3],
            "edit_version": r[4],
            "author": r[5],
            "created_at": r[6].isoformat(),
        }
        for r in rows[:50]
    ]
    return DeveloperPage(
        items=items, next_offset=offset + 50 if len(rows) > 50 else None, limit=50
    )


@router.post("/orgs/{org}/commands")
def command(
    org: str,
    body: DeveloperCommand,
    *,
    user: User,
    conn: Connection,
    idempotency_key: Annotated[str, Header(min_length=1, max_length=128)],
):
    org = identifier(org)
    permission = "manage" if body.operation == "application_register" else "request"
    access(conn, user, org, permission)  # Recheck even for a cached response.
    if not re.fullmatch(r"[A-Za-z0-9_.:-]+", idempotency_key):
        raise HTTPException(422, "invalid idempotency key")
    sha = digest(canonical(body.model_dump()))
    conn.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
        (org + ":" + user + ":" + idempotency_key,),
    )
    old = conn.execute(
        "SELECT request_digest,response FROM api_idempotency WHERE org_id=%s AND actor=%s AND key=%s",
        (org, user, idempotency_key),
    ).fetchone()
    if old:
        if old[0] != sha:
            raise HTTPException(409, "idempotency key content conflict")
        return old[1]
    if body.operation == "policy_draft":
        from .policy_api import create

        result = create(org, body.payload, user=user, conn=conn).model_dump()
    else:
        from .hosted import register

        result = register(org, body.payload.model_dump(), user=user, conn=conn)
    conn.execute(
        "INSERT INTO api_idempotency(org_id,actor,key,request_digest,response) VALUES (%s,%s,%s,%s,%s)",
        (org, user, idempotency_key, sha, Jsonb(result)),
    )
    return result


class DeveloperServiceScopes(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    scopes: list[Literal["runs:submit", "runs:read"]] = Field(
        min_length=1, max_length=2
    )


@router.put("/repositories/{repo}/service-identities/{credential}")
def scopes(
    repo: str,
    credential: str,
    body: DeveloperServiceScopes,
    *,
    user: User,
    conn: Connection,
):
    from .hosted import repository

    repo = identifier(repo)
    org, _ = repository(conn, user, repo, "manage")
    row = conn.execute(
        "UPDATE ci_credentials SET scopes=%s WHERE id=%s AND repo_id=%s AND revoked_at IS NULL RETURNING id",
        (body.scopes, identifier(credential), repo),
    ).fetchone()
    if not row:
        raise HTTPException(404, "active service identity unavailable")
    record(conn, org, user, "service_identity.permissions_changed", credential)
    return {"scopes": body.scopes}


@router.get("/repositories/{repo}/service-runs", response_model=DeveloperPage)
def service_runs(
    repo: str,
    request: Request,
    offset: int = Query(0, ge=0, le=10000),
    *,
    conn: Connection,
):
    token = request.headers.get("authorization", "")
    if not token.startswith("Bearer "):
        raise HTTPException(401, "service credential required")
    authorized = conn.execute(
        "SELECT id FROM ci_credentials WHERE repo_id=%s AND token_hash=%s AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>now()) AND 'runs:read'=ANY(scopes)",
        (identifier(repo), hashlib.sha256(token[7:].encode()).hexdigest()),
    ).fetchone()
    if not authorized:
        raise HTTPException(403, "repository read credential required")
    rows = conn.execute(
        "SELECT h.external_id,r.body->'target'->>'commit',r.body->'decision'->>'gate' FROM hosted_runs h JOIN appsec_runs r ON r.id=h.history_id WHERE h.repo_id=%s ORDER BY h.external_id LIMIT 51 OFFSET %s",
        (repo, offset),
    ).fetchall()
    return DeveloperPage(
        items=[{"run_id": r[0], "commit": r[1], "gate": r[2]} for r in rows[:50]],
        next_offset=offset + 50 if len(rows) > 50 else None,
        limit=50,
    )


@router.get("/openapi.json")
def contract(*, user: User):
    from .hosted import app

    return app.openapi()


@router.get("/reference", include_in_schema=False)
def reference(*, user: User):
    from html import escape

    from fastapi.responses import HTMLResponse

    from .hosted import app

    rows = []
    for path, methods in sorted(app.openapi()["paths"].items()):
        if not path.startswith("/api/v1/"):
            continue
        for method, operation in methods.items():
            if method not in {"get", "post", "put", "patch", "delete"}:
                continue
            rows.append(
                "<tr><td>"
                + method.upper()
                + "</td><td><code>"
                + escape(path)
                + "</code></td><td>"
                + escape(operation.get("summary", ""))
                + "</td></tr>"
            )
    return HTMLResponse(
        '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Security-as-Code API v1</title><main><h1>Security-as-Code API v1</h1><p>Authenticated user APIs use OIDC Bearer tokens. CI/service APIs require repository-scoped credentials. Plugin ABI: 1.</p><p><a href="/api/v1/developer/openapi.json">Download OpenAPI contract</a></p><table><caption>Versioned operations</caption><thead><tr><th>Method</th><th>Path</th><th>Operation</th></tr></thead><tbody>'
        + "".join(rows)
        + "</tbody></table></main></html>"
    )
