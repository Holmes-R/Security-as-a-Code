"""Versioned authoring API; all resources are authorized against their organization."""

from datetime import datetime
from typing import Literal

import yaml
from fastapi import APIRouter, HTTPException, Query
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

from . import policy_management as pm
from . import policy_service as service
from .administration_api import Connection, User, access, identifier
from .core import canonical, digest
from .policy_editor import patch_source

router = APIRouter(prefix='/api/v1/orgs/{org}/policy-workspace')


class Source(BaseModel):
    model_config = ConfigDict(extra='forbid',strict=True)
    source: str = Field(max_length=128000)


class Edit(Source):
    edit_version: int = Field(ge=1)


class Change(BaseModel):
    model_config = ConfigDict(extra='forbid',strict=True)
    action: Literal['request_review','approve','reject','publish','deprecate','archive']
    edit_version: int = Field(ge=1)
    comment: str = Field(default='',max_length=4000)
    publication_at: str | None = None


class Context(BaseModel):
    model_config = ConfigDict(extra='forbid',strict=True)
    applications: str = Field(pattern=r'^[A-Za-z0-9_.-]{1,100}$')
    environments: str = Field(min_length=1,max_length=100)
    business_units: str = Field(default='default',min_length=1,max_length=100)
    teams: str = Field(default='default',min_length=1,max_length=100)


class Preview(BaseModel):
    model_config = ConfigDict(extra='forbid',strict=True)
    context: Context
    source: str | None = Field(default=None,max_length=128000)


class Simulation(Preview):
    repository_id: str
    run_ids: list[str] = Field(min_length=1,max_length=100)
    evaluated_at: str


class Patch(Source):
    path: list[str] = Field(min_length=1,max_length=5)
    value: str | int | bool


class VersionResult(BaseModel):
    id: str


def scope(conn,user,org,permission='read'):
    org = identifier(org)
    access(conn,user,org,permission)
    return org


def preview_chain(conn,org,body):
    policies = service.published(conn,org)
    if body.source is not None:
        doc = pm.parse(body.source)
        policies = [p for p in policies if p['id'] != doc['id']]+[doc]
    return policies


@router.get('/schema')
def schema(org: str, *, user: User, conn: Connection):
    scope(conn,user,org)
    return pm.SCHEMA


@router.get('/catalog')
def catalog(org: str, *, user: User, conn: Connection):
    scope(conn,user,org)
    return pm.registry()


@router.get('/templates')
def templates(org: str, sources: list[str] = Query(default=[]), *, user: User, conn: Connection):
    scope(conn,user,org)
    result = pm.templates()
    for item in result:
        item['available'] = set(item['required_sources']) <= set(sources)
        item['source'] = yaml.safe_dump(item['policy'],sort_keys=False)
    return result


@router.post('/validate')
def validate(org: str, body: Source, *, user: User, conn: Connection):
    scope(conn,user,org)
    try:
        return {'valid':True,'policy':pm.parse(body.source),'diagnostics':[]}
    except pm.PolicyError as exc:
        return {'valid':False,'policy':None,'diagnostics':[exc.diagnostic]}


@router.post('/patch')
def patch(org: str, body: Patch, *, user: User, conn: Connection):
    scope(conn,user,org)
    return patch_source(body.source,body.path,body.value)


@router.post('/preview')
def preview(org: str, body: Preview, *, user: User, conn: Connection):
    scope(conn,user,org)
    return pm.effective(preview_chain(conn,org,body),body.context.model_dump())


@router.post('/simulate')
def simulate(org: str, body: Simulation, *, user: User, conn: Connection):
    from .hosted import repository
    from .milestone2 import instant
    org = scope(conn,user,org)
    repo = identifier(body.repository_id)
    actual,_ = repository(conn,user,repo)
    if str(actual)!=org:
        raise HTTPException(404,'repository unavailable')
    instant(body.evaluated_at)
    resolved = pm.effective(preview_chain(conn,org,body),body.context.model_dump())
    approvals = {'version':1,'exceptions':[r[0] for r in conn.execute("SELECT body FROM exception_reviews WHERE repo_id=%s AND status='approved'",(repo,)).fetchall()]}
    results = []
    for identity in body.run_ids:
        row = conn.execute('SELECT r.body FROM hosted_runs h JOIN appsec_runs r ON r.id=h.history_id WHERE h.repo_id=%s AND h.external_id=%s',(repo,identity)).fetchone()
        if not row:
            raise HTTPException(404,'run unavailable')
        result = pm.simulate(resolved,row[0],body.evaluated_at,approvals)
        result['run_id'] = identity
        results.append(result)
    application = conn.execute('SELECT a.id,a.name FROM applications a JOIN repositories r ON r.app_id=a.id WHERE r.id=%s',(repo,)).fetchone()
    return {'results':results,'affected_applications':[{'id':str(application[0]),'name':application[1],'selector':body.context.applications}], 'estimated_gate_changes':sum(r['gate_changed'] for r in results),'writes_active_decisions':False}


@router.get('/versions')
def versions(org: str, offset: int = Query(0,ge=0,le=10000), *, user: User, conn: Connection):
    org = scope(conn,user,org)
    rows = conn.execute('SELECT id,policy_key,revision,state,edit_version,author,created_at FROM policy_drafts WHERE org_id=%s ORDER BY created_at DESC,id LIMIT 50 OFFSET %s',(org,offset)).fetchall()
    return [{'id':str(r[0]),'policy_id':r[1],'revision':r[2],'state':r[3],'edit_version':r[4],'author':r[5],'created_at':r[6].isoformat()} for r in rows]


@router.post('/versions',status_code=201,response_model=VersionResult)
def create(org: str, body: Source, *, user: User, conn: Connection):
    org = scope(conn,user,org,'request')
    return VersionResult(id=service.create(conn,org,user,body.source))


@router.get('/versions/{version}')
def detail(org: str, version: str, *, user: User, conn: Connection):
    org = scope(conn,user,org)
    identity = identifier(version)
    row = service.load(conn,org,identity)
    row['id'] = identity
    row['reviews'] = [{'actor':r[0],'action':r[1],'comment':r[2],'digest':r[3],'at':r[4].isoformat()} for r in conn.execute('SELECT actor,action,comment,digest,created_at FROM policy_reviews WHERE draft_id=%s ORDER BY id',(identity,)).fetchall()]
    return row


@router.put('/versions/{version}',response_model=VersionResult)
def save(org: str, version: str, body: Edit, *, user: User, conn: Connection):
    org = scope(conn,user,org,'request')
    identity = identifier(version)
    service.save(conn,org,identity,user,body.source,body.edit_version)
    return VersionResult(id=identity)


@router.post('/versions/{version}/transition',response_model=VersionResult)
def transition(org: str, version: str, body: Change, *, user: User, conn: Connection):
    from .milestone2 import instant
    org = scope(conn,user,org)
    identity = identifier(version)
    at: datetime | None = instant(body.publication_at) if body.publication_at else None
    service.transition(conn,org,identity,user,body.action,body.edit_version,body.comment,at)
    return VersionResult(id=identity)


@router.post('/versions/{version}/rollback',status_code=201,response_model=VersionResult)
def rollback(org: str, version: str, *, user: User, conn: Connection):
    org = scope(conn,user,org,'request')
    row = conn.execute('SELECT source FROM policy_publications WHERE id=%s AND org_id=%s',(identifier(version),org)).fetchone()
    if not row:
        raise HTTPException(404,'published source unavailable')
    return VersionResult(id=service.create(conn,org,user,row[0]))


@router.post('/bundle')
def export_bundle(org: str, body: Context, *, user: User, conn: Connection):
    org = scope(conn,user,org)
    result = pm.bundle(service.published(conn,org),body.model_dump())
    sha = digest(canonical(result))
    conn.execute('INSERT INTO policy_bundles(org_id,digest,body) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING',(org,sha,Jsonb(result)))
    return {'bundle':result,'sha256':sha}


@router.get('/bundles/{sha}')
def pinned_bundle(org: str, sha: str, *, user: User, conn: Connection):
    org = scope(conn,user,org)
    row = conn.execute('SELECT body FROM policy_bundles WHERE org_id=%s AND digest=%s',(org,sha)).fetchone()
    if not row:
        raise HTTPException(404,'bundle unavailable')
    return {'bundle':row[0],'sha256':sha}
