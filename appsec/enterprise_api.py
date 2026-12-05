"""Operator-registered connections, organization authorization and durable outbound work."""
import json
import os
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, HTTPException, Query
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

from .administration_api import Connection, User, access, identifier
from .audit import record
from .enterprise import (
    CATALOG,
    EVENTS,
    Connector,
    HTTPTransport,
    MockTransport,
    ProviderError,
)

router=APIRouter(prefix='/api/v1/orgs/{org}/integrations')
_mock_state={}


def registry():
    path=os.environ.get('APPSEC_ENTERPRISE_REGISTRY')
    return json.loads(Path(path).read_text()) if path else {}


def configured(key,org,kind):
    entry=registry().get(key)
    if not entry or entry.get('organization')!=str(org) or entry.get('kind')!=kind:raise HTTPException(422,'operator integration configuration unavailable')
    if entry.get('mode')=='mock':return Connector(kind,MockTransport(_mock_state.setdefault(key,{})),entry.get('resource','sandbox'))
    if entry.get('mode')!='live' or os.environ.get('APPSEC_ENABLE_EXTERNAL_DELIVERY')!='true':raise HTTPException(409,'external delivery disabled')
    return Connector(kind,HTTPTransport(entry['url'],entry['credential_reference']),entry['resource'])


def scope(conn,user,org,permission='read'):
    org=identifier(org);access(conn,user,org,permission);return org


def connection(conn,org,identity,lock=False):
    row=conn.execute('SELECT kind,registry_key,enabled,created_by,subscriptions FROM enterprise_integrations WHERE org_id=%s AND id=%s'+(' FOR UPDATE' if lock else ''),(org,identifier(identity))).fetchone()
    if not row:raise HTTPException(404,'integration unavailable')
    return row


class Registration(BaseModel):
    model_config=ConfigDict(extra='forbid',strict=True)
    name:str=Field(pattern=r'^[A-Za-z0-9_.-]{1,80}$')
    kind:str
    registry_key:str=Field(pattern=r'^[A-Za-z0-9_.-]{1,80}$')
    subscriptions:list[str]=Field(default_factory=list,max_length=8)


class Event(BaseModel):
    model_config=ConfigDict(extra='forbid',strict=True)
    key:str=Field(pattern=r'^[A-Za-z0-9_.:-]{1,160}$')
    event:str
    operation:Literal['notify','issue','status','assignment','close']
    reference:str=Field(pattern=r'^[A-Za-z0-9_.:-]{1,160}$')
    repository_id:str|None=None
    commit:str|None=None
    gate:Literal['allow','block']|None=None
    ticket:str|None=None


@router.get('/catalog')
def catalog(org:str,*,user:User,conn:Connection):
    scope(conn,user,org)
    return [{'kind':k,'capabilities':sorted(v),'verification':'mock contracts only','setup':'Operator registry entry and secret reference required; external delivery disabled by default'} for k,v in CATALOG.items()]


@router.get('')
def integrations(org:str,*,user:User,conn:Connection):
    org=scope(conn,user,org)
    return [{'id':str(r[0]),'name':r[1],'kind':r[2],'enabled':r[3],'subscriptions':r[4],'last_sync':r[5],'error_code':r[6]} for r in conn.execute('SELECT id,name,kind,enabled,subscriptions,last_sync,last_error FROM enterprise_integrations WHERE org_id=%s ORDER BY name LIMIT 100',(org,)).fetchall()]


@router.post('',status_code=201)
def register(org:str,body:Registration,*,user:User,conn:Connection):
    org=scope(conn,user,org,'manage')
    if body.kind not in CATALOG or not set(body.subscriptions)<=EVENTS:raise HTTPException(422,'unsupported capability/event')
    configured(body.registry_key,org,body.kind)
    identity=str(uuid.uuid4())
    conn.execute('INSERT INTO enterprise_integrations(id,org_id,name,kind,registry_key,subscriptions,created_by) VALUES (%s,%s,%s,%s,%s,%s,%s)',(identity,org,body.name,body.kind,body.registry_key,body.subscriptions,user))
    record(conn,org,user,'integration.registered',identity)
    return {'id':identity}


@router.delete('/{integration}')
def disconnect(org:str,integration:str,*,user:User,conn:Connection):
    org=scope(conn,user,org,'manage');connection(conn,org,integration,True)
    conn.execute('UPDATE enterprise_integrations SET enabled=false WHERE id=%s',(integration,))
    conn.execute("UPDATE enterprise_deliveries SET status='cancelled' WHERE integration_id=%s AND status IN ('queued','retry')",(integration,))
    record(conn,org,user,'integration.disconnected',integration)
    return {'disconnected':True}


@router.post('/{integration}/health')
def health(org:str,integration:str,*,user:User,conn:Connection):
    org=scope(conn,user,org,'manage');kind,key,enabled,_,_=connection(conn,org,integration)
    if not enabled:raise HTTPException(409,'integration disconnected')
    provider=configured(key,org,kind)
    # Notifications have no side-effect-free health probe; configuration is not delivery verification.
    operation='repository' if 'repository' in provider.capabilities else 'groups' if 'groups' in provider.capabilities else None
    try:
        if operation:provider.execute(operation,{},'health')
        return {'status':'reachable' if operation else 'configured','capabilities':provider.capabilities,'delivery_verified':False}
    except ProviderError as exc:return {'status':'unavailable','error_code':exc.code}


@router.post('/{integration}/events',status_code=202)
def enqueue(org:str,integration:str,body:Event,*,user:User,conn:Connection):
    from .hosted import repository
    org=scope(conn,user,org,'manage');kind,_,enabled,_,subscriptions=connection(conn,org,integration,True)
    if not enabled:raise HTTPException(409,'integration disconnected')
    if body.event not in EVENTS or body.event not in subscriptions or body.operation not in CATALOG[kind]:raise HTTPException(422,'event not subscribed or capability unavailable')
    payload={'event':body.event,'reference':body.reference,'requested_by':user}
    if body.repository_id:
        actual,_=repository(conn,user,identifier(body.repository_id),'manage')
        if str(actual)!=org:raise HTTPException(404,'repository unavailable')
        payload['repository_id']=body.repository_id
    if body.operation=='close':
        if not body.repository_id:raise HTTPException(422,'verified finding repository required')
        rows=conn.execute('SELECT state FROM posture_schedules WHERE repo_id=%s',(body.repository_id,)).fetchall()
        if not any(f['id']==body.reference and f['status']=='closed' and f.get('closed_by_verification') for (state,) in rows for f in state.get('findings',[])):raise HTTPException(409,'matching passing verification required')
        payload['verification']='pass'
    if body.commit:payload['commit']=body.commit
    if body.gate:payload['gate']=body.gate
    if body.ticket:payload['ticket']=body.ticket
    old=conn.execute('SELECT id,payload,operation FROM enterprise_deliveries WHERE integration_id=%s AND event_key=%s',(integration,body.key)).fetchone()
    if old:
        if old[1]!=payload or old[2]!=body.operation:raise HTTPException(409,'event key content conflict')
        return {'id':str(old[0]),'duplicate':True}
    identity=str(uuid.uuid4())
    conn.execute('INSERT INTO enterprise_deliveries(id,org_id,integration_id,event_key,operation,payload) VALUES (%s,%s,%s,%s,%s,%s)',(identity,org,integration,body.key,body.operation,Jsonb(payload)))
    record(conn,org,user,'integration.enqueued',identity)
    return {'id':identity,'duplicate':False}


@router.get('/{integration}/deliveries')
def deliveries(org:str,integration:str,offset:int=Query(0,ge=0,le=10000),*,user:User,conn:Connection):
    org=scope(conn,user,org);connection(conn,org,integration)
    return [{'id':str(r[0]),'status':r[1],'attempts':r[2],'error_code':r[3],'remote_id':r[4],'at':r[5]} for r in conn.execute('SELECT id,status,attempts,error_code,remote_id,created_at FROM enterprise_deliveries WHERE org_id=%s AND integration_id=%s ORDER BY created_at DESC,id LIMIT 50 OFFSET %s',(org,integration,offset)).fetchall()]


@router.post('/{integration}/deliveries/{delivery}/retry')
def retry(org:str,integration:str,delivery:str,*,user:User,conn:Connection):
    org=scope(conn,user,org,'manage');_,_,enabled,_,_=connection(conn,org,integration,True)
    if not enabled:raise HTTPException(409,'integration disconnected')
    row=conn.execute("UPDATE enterprise_deliveries SET status='queued',attempts=0,available_at=now() WHERE org_id=%s AND integration_id=%s AND id=%s AND status='dead' RETURNING id",(org,integration,identifier(delivery))).fetchone()
    if not row:raise HTTPException(409,'dead delivery required')
    record(conn,org,user,'integration.delivery_retried',delivery)
    return {'queued':True}


def deliver_due(conn):
    rows=conn.execute("SELECT d.id,d.org_id,d.integration_id,d.operation,d.payload,d.attempts FROM enterprise_deliveries d WHERE d.status IN ('queued','retry') AND d.available_at<=now() ORDER BY d.available_at FOR UPDATE SKIP LOCKED LIMIT 10").fetchall()
    for identity,org,integration,operation,payload,attempts in rows:
        remote=None;error=None;status='delivered'
        try:
            kind,key,enabled,actor,_=connection(conn,str(org),str(integration),True)
            access(conn,actor,str(org),'manage')
            access(conn,payload['requested_by'],str(org),'manage')
            if not enabled:raise ProviderError('disconnected')
            provider=configured(key,org,kind)
            result=provider.execute(operation,payload,str(identity));remote=result.get('remote_id')
        except HTTPException:status='dead';error='authorization_or_configuration_unavailable'
        except ProviderError as exc:
            error=exc.code;status='retry' if exc.retryable and attempts<4 else 'dead'
        conn.execute('UPDATE enterprise_deliveries SET status=%s,attempts=attempts+1,available_at=%s,error_code=%s,remote_id=%s WHERE id=%s',(status,datetime.now(UTC)+timedelta(seconds=min(900,5*2**attempts)),error,remote,identity))
        conn.execute('INSERT INTO enterprise_delivery_history(delivery_id,status,error_code) VALUES (%s,%s,%s)',(identity,status,error))
        conn.execute('UPDATE enterprise_integrations SET last_sync=now(),last_error=%s WHERE id=%s',(error,integration))
        record(conn,org,'service:integrations','integration.delivery_finished',str(identity),status=status)


class RepositoryRegistration(BaseModel):
    model_config=ConfigDict(extra='forbid',strict=True)
    application_name:str=Field(pattern=r'^[A-Za-z0-9_.-]{1,100}$')


@router.post('/{integration}/repositories',status_code=201)
def register_repository(org:str,integration:str,body:RepositoryRegistration,*,user:User,conn:Connection):
    from .hosted import register as register_application
    org=scope(conn,user,org,'manage');kind,key,enabled,_,_=connection(conn,org,integration,True)
    if not enabled:raise HTTPException(409,'integration disconnected')
    provider=configured(key,org,kind)
    if 'repository' not in provider.capabilities:raise HTTPException(422,'repository capability unavailable')
    try:provider.execute('repository',{},'registration')
    except ProviderError as exc:raise HTTPException(502,exc.code) from None
    return register_application(org,{'name':body.application_name,'repository':provider.resource},user,conn)
