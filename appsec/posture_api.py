"""Tenant-authorized scheduling and exact-plan review, mounted by hosted.py."""
import re
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException
from psycopg.types.json import Jsonb

from . import posture
from .config import current_settings, secret
from .core import fields
from .git_provider import configured
from .hosted import db, identifier, repository, subject
from .posture_store import save

router=APIRouter(prefix='/api/v1/repositories/{repo}/posture')


def now():return datetime.now(UTC).isoformat()


def resource(conn,user,repo,environment,permission='read',lock=False):
    repo=identifier(repo);repository(conn,user,repo,permission)
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}',environment):raise HTTPException(422,'invalid environment')
    row=conn.execute('SELECT state,integration FROM posture_schedules WHERE repo_id=%s AND environment=%s'+(' FOR UPDATE' if lock else ''),(repo,environment)).fetchone()
    if not row:raise HTTPException(404,'schedule unavailable')
    return repo,row[0],row[1]


@router.get('')
def list_schedules(repo: str,user=Depends(subject),conn=Depends(db)):
    repo=identifier(repo);repository(conn,user,repo)
    return [{'environment':r[0],'interval':r[1]['interval'],'findings':r[1]['findings']} for r in conn.execute('SELECT environment,state FROM posture_schedules WHERE repo_id=%s ORDER BY environment',(repo,)).fetchall()]


@router.put('/{environment}')
def configure_schedule(repo: str,environment: str,body: dict,user=Depends(subject),conn=Depends(db)):
    repo=identifier(repo);org,identity=repository(conn,user,repo,'manage')
    fields(body,['policy_id','integration','interval'],'schedule')
    if conn.execute('SELECT 1 FROM policy_publications WHERE hosted_policy_id=%s AND org_id=%s',(identifier(body['policy_id']),org)).fetchone():
        raise HTTPException(409,'advanced policy requires a pinned bundle evaluator; legacy schedule cannot drop inherited/evidence requirements')
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}',environment) or type(body['integration']) is not str:raise HTTPException(422,'invalid schedule')
    # Prevent simultaneous first creation and update, before a row exists to lock.
    conn.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',(repo+':'+environment,))
    row=conn.execute('SELECT body FROM hosted_policies WHERE org_id=%s AND id=%s',(org,identifier(body['policy_id']))).fetchone()
    if not row:raise HTTPException(404,'organization policy unavailable')
    configured(body['integration'],identity)  # Operator-managed registry; never a caller-supplied path/token.
    app_id=conn.execute('SELECT app_id FROM repositories WHERE id=%s',(repo,)).fetchone()[0]
    fresh=posture.initial(str(app_id),environment,identity,row[0],body['interval'])
    old=conn.execute('SELECT state,integration FROM posture_schedules WHERE repo_id=%s AND environment=%s FOR UPDATE',(repo,environment)).fetchone()
    if old:
        state=old[0]
        if old[1]!=body['integration']:raise HTTPException(409,'integration cannot change on an existing schedule')
        state['policy']=fresh['policy'];state['interval']=fresh['interval']
        posture.audit(state,'schedule_updated',now(),actor=user,policy_version=posture.fingerprint(state['policy']),hosted_policy_id=body['policy_id'])
        save(conn,repo,environment,state)
    else:
        posture.audit(fresh,'schedule_created',now(),actor=user,policy_version=posture.fingerprint(fresh['policy']),hosted_policy_id=body['policy_id'])
        conn.execute('INSERT INTO posture_schedules(repo_id,environment,application_id,integration,state) VALUES (%s,%s,%s,%s,%s)',(repo,environment,app_id,body['integration'],Jsonb(fresh)))
        save(conn,repo,environment,fresh)
    return {'scheduled':True}


@router.get('/{environment}')
def posture_detail(repo: str,environment: str,user=Depends(subject),conn=Depends(db)):
    return resource(conn,user,repo,environment)[1]


@router.post('/{environment}/evaluate')
def evaluate_now(repo: str,environment: str,user=Depends(subject),conn=Depends(db)):
    rid,state,integration=resource(conn,user,repo,environment,'manage',True)
    posture.tick(state,configured(integration,state['repository']),now())
    save(conn,rid,environment,state);return state


@router.post('/{environment}/plans')
def propose(repo: str,environment: str,body: dict,user=Depends(subject),conn=Depends(db)):
    rid,state,integration=resource(conn,user,repo,environment,'manage',True)
    fields(body,['finding_id'],'plan')
    result=posture.plan(state,configured(integration,state['repository']),body['finding_id'],user,now())
    save(conn,rid,environment,state);return result


@router.post('/{environment}/plans/{pid}/approve')
def approval(repo: str,environment: str,pid: str,body: dict,user=Depends(subject),conn=Depends(db)):
    rid,state,_integration=resource(conn,user,repo,environment,'approve',True)
    fields(body,['digest','approved'],'approval')
    if type(body['approved']) is not bool or pid not in state['plans']:raise HTTPException(422,'invalid approval')
    posture.approve(state,pid,user,body['approved'],now(),body['digest'])
    save(conn,rid,environment,state);return state['plans'][pid]


@router.post('/{environment}/plans/{pid}/publish')
def publish(repo: str,environment: str,pid: str,user=Depends(subject),conn=Depends(db)):
    rid,state,integration=resource(conn,user,repo,environment,'manage',True)
    if pid not in state['plans']:raise HTTPException(404,'plan unavailable')
    def permission(actor,kind):repository(conn,actor,rid,kind)
    result=posture.publish(state,configured(integration,state['repository']),pid,now(),permission)
    save(conn,rid,environment,state);return result


@router.post('/{environment}/plans/{pid}/verify')
def verify(repo: str,environment: str,pid: str,body: dict,user=Depends(subject),conn=Depends(db)):
    rid,state,integration=resource(conn,user,repo,environment,'manage',True)
    fields(body,['event_id'],'verification')
    if type(body['event_id']) is not str or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,160}',body['event_id']) or pid not in state['plans']:raise HTTPException(422,'invalid verification event')
    posture.verify(state,configured(integration,state['repository']),pid,body['event_id'],now())
    save(conn,rid,environment,state);return state['plans'][pid]


# Public notification route is mounted separately; it authenticates the raw body with a
# repository-specific HMAC secret, then asks the provider for the actual merged SHA.
import hashlib
import hmac
import json
from pathlib import Path

from fastapi import Request

webhooks=APIRouter()


def authenticate_delivery(raw, signature, secret):
    expected='sha256='+hmac.new(secret.encode(),raw,hashlib.sha256).hexdigest()
    if not secret or not re.fullmatch(r'sha256=[0-9a-f]{64}',signature) or not hmac.compare_digest(expected,signature):raise HTTPException(401,'invalid webhook signature')


async def webhook_body(request: Request):return await request.body()


@webhooks.post('/api/v1/integrations/{integration}/github/events')
def github_delivery(integration: str,request: Request,raw: bytes=Depends(webhook_body),conn=Depends(db)):
    registry=json.loads(Path(current_settings().integrations_file).read_text())
    spec=registry.get(integration)
    if not spec or spec['provider']!='github' or not spec.get('webhook_secret_env'):raise HTTPException(404,'webhook integration unavailable')
    authenticate_delivery(raw,request.headers.get('x-hub-signature-256',''),secret(spec['webhook_secret_env']))
    event_id=request.headers.get('x-github-delivery','')
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,100}',event_id):raise HTTPException(422,'invalid delivery identifier')
    try:payload=json.loads(raw)
    except ValueError:raise HTTPException(422,'invalid webhook JSON') from None
    if type(payload) is not dict or type(payload.get('repository')) is not dict:raise HTTPException(422,'invalid webhook structure')
    if payload['repository'].get('full_name')!=spec['repository']:raise HTTPException(403,'webhook repository mismatch')
    conn.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',('delivery:'+integration+':'+event_id,))
    old=conn.execute('SELECT payload_sha256 FROM posture_deliveries WHERE integration=%s AND delivery_id=%s',(integration,event_id)).fetchone()
    payload_hash=hashlib.sha256(raw).hexdigest()
    if old:
        if old[0]!=payload_hash:raise HTTPException(409,'conflicting webhook delivery')
        return {'accepted':True,'duplicate':True}
    conn.execute('INSERT INTO posture_deliveries(integration,delivery_id,payload_sha256) VALUES (%s,%s,%s)',(integration,event_id,payload_hash))
    if request.headers.get('x-github-event')!='pull_request' or payload.get('action')!='closed':return {'accepted':True}
    # Never trust the payload's merge SHA, merge flag, diff or source content.
    rows=conn.execute('SELECT s.repo_id,s.environment FROM posture_schedules s JOIN repositories r ON r.id=s.repo_id WHERE s.integration=%s AND r.identity=%s',(integration,spec['repository'])).fetchall()
    for rid,environment in rows:
        state=conn.execute('SELECT state FROM posture_schedules WHERE repo_id=%s AND environment=%s FOR UPDATE',(rid,environment)).fetchone()[0]
        for pid,plan in state['plans'].items():
            if plan['status'] in ('pr_open','verification_failed','verified') and plan['pr']['id']==payload.get('number'):
                posture.verify(state,configured(integration,spec['repository']),pid,'github:'+event_id,now())
        save(conn,rid,environment,state)
    return {'accepted':True}
