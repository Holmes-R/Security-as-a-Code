"""Organization registry with exact-version approval and fail-closed execution."""

import uuid

from fastapi import APIRouter, HTTPException, Query
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from . import plugins
from .administration_api import Connection, User, access, identifier
from .audit import record

router = APIRouter(prefix="/api/v1/orgs/{org}/plugins")


def scope(conn, user, org, permission="read"):
    org = identifier(org)
    access(conn, user, org, permission)
    return org


def load(conn, org, identity, lock=False):
    row = conn.execute(
        "SELECT manifest,state,enabled,registered_by,reviewer FROM plugin_versions WHERE id=%s AND org_id=%s"
        + (" FOR UPDATE" if lock else ""),
        (identifier(identity), org),
    ).fetchone()
    if not row:
        raise HTTPException(404, "plugin unavailable")
    return row


def event(conn, org, user, identity, action, sha, comment=""):
    conn.execute(
        "INSERT INTO plugin_history(org_id,plugin_id,actor,action,digest,comment) VALUES (%s,%s,%s,%s,%s,%s)",
        (org, identity, user, action, sha, comment),
    )
    record(conn, org, user, "plugin." + action, identity, digest=sha)


@router.get("")
def listing(
    org: str, offset: int = Query(0, ge=0, le=10000), *, user: User, conn: Connection
):
    org = scope(conn, user, org)
    rows = conn.execute(
        "SELECT id,name,version,state,enabled,digest FROM plugin_versions WHERE org_id=%s ORDER BY created_at DESC,id LIMIT 51 OFFSET %s",
        (org, offset),
    ).fetchall()
    return {
        "items": [
            dict(
                zip(
                    ["id", "name", "version", "state", "enabled", "digest"],
                    [str(r[0]), *r[1:]],
                    strict=True,
                )
            )
            for r in rows[:50]
        ],
        "next_offset": offset + 50 if len(rows) > 50 else None,
        "limit": 50,
    }


@router.post("", status_code=201)
def register(org: str, body: plugins.PluginManifest, *, user: User, conn: Connection):
    org = scope(conn, user, org, "manage")
    conn.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
        (org + ":" + body.name + ":" + body.version,),
    )
    old = conn.execute(
        "SELECT id,digest FROM plugin_versions WHERE org_id=%s AND name=%s AND version=%s",
        (org, body.name, body.version),
    ).fetchone()
    if old:
        if old[1] != body.integrity:
            raise HTTPException(409, "plugin version conflicts with registered content")
        return {"id": str(old[0]), "duplicate": True}
    identity = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO plugin_versions(id,org_id,name,version,digest,manifest,registered_by) VALUES (%s,%s,%s,%s,%s,%s,%s)",
        (
            identity,
            org,
            body.name,
            body.version,
            body.integrity,
            Jsonb(body.model_dump()),
            user,
        ),
    )
    event(conn, org, user, identity, "registered", body.integrity)
    return {"id": identity, "enabled": False, "state": "pending"}


@router.get("/{plugin}")
def detail(org: str, plugin: str, *, user: User, conn: Connection):
    org = scope(conn, user, org)
    row = load(conn, org, plugin)
    return {
        "manifest": row[0],
        "state": row[1],
        "enabled": row[2],
        "compatible": row[0]["compatibility"] == "appsec-plugin/1",
        "registered_by": row[3],
        "reviewer": row[4],
    }


class PluginReview(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    approve: bool
    comment: str = Field(min_length=1, max_length=2000)


@router.post("/{plugin}/review")
def review(org: str, plugin: str, body: PluginReview, *, user: User, conn: Connection):
    org = scope(conn, user, org, "approve")
    row = load(conn, org, plugin, True)
    if row[3] == user:
        raise HTTPException(403, "independent plugin review required")
    if row[1] != "pending" or row[0]["integrity"] != body.digest:
        raise HTTPException(409, "plugin revision is not pending or digest changed")
    state = "approved" if body.approve else "rejected"
    conn.execute(
        "UPDATE plugin_versions SET state=%s,reviewer=%s WHERE id=%s",
        (state, user, plugin),
    )
    event(conn, org, user, plugin, state, body.digest, body.comment)
    return {"state": state, "enabled": False}


class PluginState(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    enabled: bool
    deprecate: bool = False


@router.put("/{plugin}/state")
def state(org: str, plugin: str, body: PluginState, *, user: User, conn: Connection):
    org = scope(conn, user, org, "manage")
    row = load(conn, org, plugin, True)
    if body.enabled and (row[1] != "approved" or body.deprecate):
        raise HTTPException(409, "only reviewed nondeprecated plugins may be enabled")
    if body.enabled:
        try:
            plugins.PluginManifest.model_validate(row[0])
        except ValueError:
            raise HTTPException(
                409, "plugin compatibility or integrity failed"
            ) from None
    next_state = "deprecated" if body.deprecate else row[1]
    conn.execute(
        "UPDATE plugin_versions SET state=%s,enabled=%s WHERE id=%s",
        (next_state, body.enabled, plugin),
    )
    event(
        conn,
        org,
        user,
        plugin,
        "deprecated" if body.deprecate else "enabled" if body.enabled else "disabled",
        row[0]["integrity"],
    )
    return {"state": next_state, "enabled": body.enabled}


@router.get("/{plugin}/history")
def history(
    org: str, plugin: str, after: int = Query(0, ge=0), *, user: User, conn: Connection
):
    org = scope(conn, user, org)
    load(conn, org, plugin)
    rows = conn.execute(
        "SELECT id,actor,action,digest,comment,created_at FROM plugin_history WHERE org_id=%s AND plugin_id=%s AND id>%s ORDER BY id LIMIT 51",
        (org, plugin, after),
    ).fetchall()
    return {
        "items": [
            {
                "id": r[0],
                "actor": r[1],
                "action": r[2],
                "digest": r[3],
                "comment": r[4],
                "at": r[5].isoformat(),
            }
            for r in rows[:50]
        ],
        "next": rows[49][0] if len(rows) > 50 else None,
    }


class PluginInvocation(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    configuration: dict = Field(default_factory=dict)
    payload: dict = Field(default_factory=dict)


@router.post("/{plugin}/invoke")
def invoke(
    org: str, plugin: str, body: PluginInvocation, *, user: User, conn: Connection
):
    org = scope(conn, user, org, "request")
    row = load(conn, org, plugin, True)
    if row[1] != "approved" or row[2] is not True:
        raise HTTPException(409, "plugin is disabled or unapproved")
    try:
        manifest = plugins.PluginManifest.model_validate(row[0])
        result = plugins.execute(manifest, body.configuration, body.payload)
    except (ValueError, KeyError, TypeError, ValidationError):
        raise HTTPException(
            422, "invalid plugin input or incompatible package"
        ) from None
    event(conn, org, user, plugin, "invoked", manifest.integrity)
    return {
        "plugin": manifest.name,
        "version": manifest.version,
        "digest": manifest.integrity,
        "result": result,
    }
