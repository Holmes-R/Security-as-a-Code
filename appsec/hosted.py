"""Hosted boundary: authenticated tenants, scoped CI ingestion, append-only history."""
import hashlib
import logging
import re
import secrets
import time
import uuid
from contextlib import asynccontextmanager

import jwt
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from psycopg import OperationalError, errors
from psycopg.types.json import Jsonb

from . import iam, saas
from .audit import record as audit_event
from .config import Settings, activate, current_settings
from .core import InputError, canonical, fields, target
from .database import PoolTimeout, close_pools
from .database import connection as connect
from .history import ingest
from .milestone2 import check_policy, exceptions, make_run, replay
from .telemetry import ErrorTracker, correlation_id, emit, metric, span, trace_id

log = logging.getLogger('appsec.api')
log.setLevel(logging.INFO)
log.addHandler(logging.StreamHandler())
log.propagate = False


def db():
    with connect(current_settings().database_url) as conn:
        yield conn


def hosted_migrate(conn):
    from .migrations import upgrade
    upgrade(conn)


@asynccontextmanager
async def lifespan(app):
    from .migrations import verify
    try:
        cfg=Settings.from_env().validate_startup()
        with connect(cfg.database_url) as conn:
            if cfg.auto_migrate:hosted_migrate(conn)
            else:verify(conn)
        with connect(cfg.database_url) as conn:audit_event(conn,None,'service:api','configuration.loaded',hashlib.sha256(repr(cfg).encode()).hexdigest())
    except Exception as exc:  # noqa: BLE001 -- Trust boundary: arbitrary provider failures are sanitized and fail closed.
        ErrorTracker().capture(exc,'startup')
        close_pools()
        raise RuntimeError('startup validation or database initialization failed; check deployment configuration') from None
    previous=activate(cfg)
    app.state.settings=cfg
    emit('startup',component='api')
    try:yield
    finally:close_pools();activate(previous);emit('shutdown',component='api')


app = FastAPI(title='Security-as-Code', version='3', lifespan=lifespan)


@app.middleware('http')
async def safe_logging(request, call_next):
    request_id=str(uuid.uuid4());context_token=correlation_id.set(request_id)
    usage_token=saas.http_usage_id.set(request_id)
    parent=request.headers.get('traceparent','')
    match=re.fullmatch(r'00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}',parent)
    trace_context=trace_id.set(match.group(1) if match and int(match.group(1),16) and int(match.group(2),16) else uuid.uuid4().hex)
    started=time.perf_counter();cfg=current_settings()
    try:
        origin=request.headers.get('origin')
        if request.method in ('POST','PUT','PATCH','DELETE') and origin and origin!=cfg.public_url:
            response=JSONResponse({'detail':'origin not allowed'},status_code=403)
        elif request.method in ('POST','PUT','PATCH','DELETE') and len(await request.body())>2*1024*1024:
            response=JSONResponse({'detail':'payload too large'},status_code=413)
        else:
            try:response=await call_next(request)
            except (OperationalError,PoolTimeout):response=JSONResponse({'detail':'database unavailable, retry shortly'},status_code=503)
            except errors.UniqueViolation:response=JSONResponse({'detail':'record already exists'},status_code=409)
            except Exception as exc:  # noqa: BLE001 -- Trust boundary: arbitrary provider failures are sanitized and fail closed.
                ErrorTracker(cfg.error_endpoint).capture(exc,'api')
                response=JSONResponse({'detail':'internal operation failed','request_id':request_id},status_code=500)
        route_name=getattr(request.scope.get('route'),'path','unmatched')
        elapsed=time.perf_counter()-started
        method=request.method if request.method in {'GET','POST','PUT','PATCH','DELETE','OPTIONS','HEAD'} else 'OTHER'
        metric('appsec_http_requests_total',route=route_name,method=method,status=response.status_code)
        metric('appsec_http_seconds_sum',elapsed,route=route_name)
        metric('appsec_http_seconds_count',route=route_name)
        emit('request',route=route_name,method=method,status=response.status_code,duration_seconds=elapsed)
        response.headers['X-Request-ID']=request_id
        response.headers['X-Trace-ID']=trace_id.get()
        response.headers['Cache-Control']='no-store'
        response.headers['X-Content-Type-Options']='nosniff'
        return response
    finally:correlation_id.reset(context_token);trace_id.reset(trace_context);saas.http_usage_id.reset(usage_token)


@app.exception_handler(InputError)
async def invalid(request, exc):
    return JSONResponse({'detail':'invalid policy, snapshot or run contract'},status_code=422)


_jwks = None


def subject(request: Request):
    global _jwks
    # oauth2-proxy supplies its validated access token. Revalidate it independently.
    token = request.headers.get('x-forwarded-access-token','')
    if not token and request.headers.get('authorization','').startswith('Bearer '):token=request.headers['authorization'][7:]
    if not token: raise HTTPException(401,'sign in required')
    try:
        if _jwks is None: _jwks = jwt.PyJWKClient(current_settings().oidc_jwks_url)
        claims = jwt.decode(token,_jwks.get_signing_key_from_jwt(token).key,algorithms=['RS256'],issuer=current_settings().oidc_issuer,options={'require':['exp','iat','sub','iss'],'verify_aud':False})
        # Keycloak authorized party must be this application's OIDC client.
        if claims.get('azp') != current_settings().oidc_client_id: raise ValueError()
        return claims['sub']
    except Exception: raise HTTPException(401,'invalid identity') from None  # noqa: BLE001 -- Trust boundary: arbitrary provider failures are sanitized and fail closed.


def access(conn, user, org, permission='read'):
    row = conn.execute('SELECT role FROM memberships WHERE org_id=%s AND subject=%s',(org,user)).fetchone()
    role = row[0] if row and iam.allowed(row[0],permission) else None
    if role is None and iam.platform_admin(conn,user):role = 'platform_admin'
    if role is None:raise HTTPException(403,'organization permission required')
    saas.ensure(conn,org,write=permission!='read')
    saas.api_usage(conn,org)
    return role


def repository(conn, user, repo, permission='read'):
    row = conn.execute('SELECT a.org_id,r.identity FROM repositories r JOIN applications a ON a.id=r.app_id WHERE r.id=%s',(repo,)).fetchone()
    if not row: raise HTTPException(404,'repository unavailable')
    role = access(conn,user,row[0],permission)
    if role not in ('admin', 'organization_admin', 'platform_admin'):
        restriction = conn.execute('SELECT permissions FROM application_restrictions ar JOIN repositories r ON r.app_id=ar.app_id WHERE r.id=%s AND ar.subject=%s', (repo,user)).fetchone()
        if restriction is not None and permission not in restriction[0]:
            raise HTTPException(403, 'application permission required')
    return row


def identifier(value):
    try: return str(uuid.UUID(value))
    except (ValueError,TypeError,AttributeError): raise HTTPException(422,'invalid resource identifier') from None


@app.get('/health/live')
async def live(): return {'status':'ok'}


@app.get('/health/ready')
def ready(conn=Depends(db)):
    conn.execute('SELECT 1'); return {'status':'ready'}


@app.get('/api/v1/me')
def me(user=Depends(subject),conn=Depends(db)):
    rows=conn.execute('SELECT o.id,o.name,m.role FROM memberships m JOIN organizations o ON o.id=m.org_id WHERE subject=%s ORDER BY o.name',(user,)).fetchall()
    if iam.platform_admin(conn,user):
        rows=conn.execute("SELECT id,name,'platform_admin' FROM organizations ORDER BY name").fetchall()
    return {'subject':user,'organizations':[{'id':str(r[0]),'name':r[1],'role':r[2]} for r in rows]}


@app.get('/api/v1/orgs/{org}/applications')
def applications(org: str,user=Depends(subject),conn=Depends(db),offset: int=Query(0,ge=0,le=10000),limit: int=Query(200,ge=1,le=200)):
    org=identifier(org);access(conn,user,org)
    rows=conn.execute('SELECT a.id,a.name,r.id,r.identity,(SELECT count(*) FROM hosted_runs h WHERE h.repo_id=r.id) FROM applications a LEFT JOIN repositories r ON r.app_id=a.id WHERE a.org_id=%s AND (%s OR NOT EXISTS(SELECT 1 FROM application_restrictions ar WHERE ar.app_id=a.id AND ar.subject=%s AND NOT (\'read\'=ANY(ar.permissions)))) ORDER BY a.name,a.id LIMIT %s OFFSET %s',(org,iam.allowed(access(conn,user,org),'members'),user,limit,offset)).fetchall()
    return [{'id':str(r[0]),'name':r[1],'repository_id':str(r[2]) if r[2] else None,'repository':r[3],'run_count':r[4]} for r in rows]


@app.post('/api/v1/orgs/{org}/applications',status_code=201)
def register(org: str,body: dict,user=Depends(subject),conn=Depends(db)):
    org=identifier(org);access(conn,user,org,'manage');fields(body,['name','repository'],'application')
    if type(body['name']) is not str or not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}',body['name']): raise HTTPException(422,'invalid name')
    target(body['repository'],'a'*40)
    aid,rid=str(uuid.uuid4()),str(uuid.uuid4())
    if conn.execute('SELECT 1 FROM repositories WHERE identity=%s',(body['repository'],)).fetchone(): raise HTTPException(409,'repository already registered')
    conn.execute('INSERT INTO applications VALUES (%s,%s,%s)',(aid,org,body['name']))
    conn.execute('INSERT INTO repositories VALUES (%s,%s,%s)',(rid,aid,body['repository']))
    audit_event(conn,org,user,'application.created',aid)
    return {'id':aid,'repository_id':rid}


@app.post('/api/v1/repositories/{repo}/credentials',status_code=201)
def credential(repo: str,user=Depends(subject),conn=Depends(db)):
    repo=identifier(repo);org,_=repository(conn,user,repo,'manage')
    cid=str(uuid.uuid4()); token=secrets.token_urlsafe(48)
    conn.execute('INSERT INTO ci_credentials(id,repo_id,token_hash) VALUES (%s,%s,%s)',(cid,repo,hashlib.sha256(token.encode()).hexdigest()))
    audit_event(conn,org,user,'service_identity.created',cid)
    return {'id':cid,'token':token,'note':'shown once; revoke old credential after updating CI'}


@app.delete('/api/v1/repositories/{repo}/credentials/{credential_id}')
def revoke(repo: str,credential_id: str,user=Depends(subject),conn=Depends(db)):
    repo=identifier(repo);org,_=repository(conn,user,repo,'manage')
    conn.execute('UPDATE ci_credentials SET revoked_at=COALESCE(revoked_at,now()) WHERE id=%s AND repo_id=%s',(identifier(credential_id),repo))
    audit_event(conn,org,user,'service_identity.revoked',credential_id)
    return {'revoked':True}


def validate_run(body):
    fields(body,['version','run_id','effective','target','evidence','exceptions','evaluated_at','bundle_version','decision'],'run')
    if type(body['run_id']) is not str or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',body['run_id']): raise InputError('run id')
    fields(body['effective'],['policy','sources'],'effective')
    # Reconstruct via core to prevent arbitrary fields, snippets or unrecognized evidence from storage.
    clean=make_run(body['run_id'],body['effective'],target(body['target']['repository'],body['target']['commit']),body['evidence'],body['exceptions'],body['evaluated_at'])
    expected_sources = {cid:{k for k in ['mandatory','scope',*c['parameters']]} for cid,c in clean['effective']['policy']['controls'].items()}
    sources=body['effective']['sources']
    if set(sources)!=set(expected_sources) or any(type(sources[cid]) is not dict or set(sources[cid])!=keys or any(v not in ('baseline','repository') for v in sources[cid].values()) for cid,keys in expected_sources.items()): raise InputError('sources')
    if canonical(clean)!=canonical(body): raise InputError('unsanitized or inconsistent run')
    for cid,e in body['evidence'].items():
        if e is None: continue
        if e['status'] not in ('complete','incomplete','interrupted','error'): raise InputError('evidence status')
        for value in e['scanner'].values():
            if type(value) is not str or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',value): raise InputError('scanner metadata')
        if cid == 'django.hsts' and e['data']['settings_path'] != body['effective']['policy']['controls'][cid]['parameters']['settings_path']: raise InputError('settings path')
    replay(body)
    return body


@app.post('/api/v1/ci/runs')
def upload(body: dict,request: Request,conn=Depends(db)):
    auth=request.headers.get('authorization','')
    if not auth.startswith('Bearer '): raise HTTPException(401,'CI credential required')
    hashed=hashlib.sha256(auth[7:].encode()).hexdigest()
    # Serialize uploads and revocation using the credential row lock.
    row=conn.execute('SELECT c.repo_id,r.identity,c.id,a.org_id FROM ci_credentials c JOIN repositories r ON r.id=c.repo_id JOIN applications a ON a.id=r.app_id WHERE token_hash=%s AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>now()) AND \'runs:submit\'=ANY(c.scopes) FOR UPDATE OF c',(hashed,)).fetchone()
    if not row: raise HTTPException(401,'invalid or revoked CI credential')
    saas.ensure(conn,row[3])
    saas.api_usage(conn,row[3])
    started=time.perf_counter()
    try:
        with span('ci_evaluation',current_settings().trace_endpoint):validate_run(body)
    except (KeyError,TypeError,ValueError,RecursionError): raise HTTPException(422,'invalid run contract') from None
    if body['target']['repository']!=row[1] or any(e is not None and e['repository']!=row[1] for e in body['evidence'].values()): raise HTTPException(403,'credential repository mismatch')
    # Every uploaded approval must have been approved for this registered repository.
    # Historical snapshots remain valid even after expiry; replay uses the original time.
    for approval in body['exceptions']['exceptions']:
        known=conn.execute("SELECT 1 FROM exception_reviews WHERE repo_id=%s AND status='approved' AND body=%s",(row[0],Jsonb(approval))).fetchone()
        if not known: raise HTTPException(403,'unrecognized approval snapshot')
    for name,value in [('appsec_ci_validation_seconds_sum',time.perf_counter()-started),('appsec_ci_validation_seconds_count',1)]:
        conn.execute('INSERT INTO operation_counters VALUES (%s,%s) ON CONFLICT (name) DO UPDATE SET value=operation_counters.value+EXCLUDED.value',(name,value))
    rid=str(row[0]);external=body['run_id'];internal=str(uuid.uuid5(uuid.NAMESPACE_URL,rid+':'+external))
    audit_event(conn,row[3],'service:'+str(row[2]),'evaluation.started',internal)
    saved=dict(body,run_id=internal)
    try: ingest(conn,saved)
    except InputError: raise HTTPException(409,'run ID conflicts with stored content') from None
    saas.storage(conn,row[3],'run:'+internal,canonical(saved))
    conn.execute('INSERT INTO hosted_runs VALUES (%s,%s,%s) ON CONFLICT DO NOTHING',(rid,external,internal))
    audit_event(conn,row[3],'service:'+str(row[2]),'evaluation.completed',internal,gate=body['decision']['gate'],version=body['version'])
    return {'repository_id':rid,'run_id':external,'gate':body['decision']['gate']}


@app.get('/api/v1/repositories/{repo}/runs')
def runs(repo: str, user=Depends(subject), conn=Depends(db),
         offset: int = Query(0, ge=0, le=10000), limit: int = Query(200, ge=1, le=200),
         gate: str | None = Query(None, pattern="^(allow|block)$")):
    repo = identifier(repo)
    repository(conn, user, repo)
    rows = conn.execute("""
        SELECT external_id,commit_sha,gate,evaluated_at::text
        FROM hosted_run_summaries WHERE repo_id=%s AND (%s::text IS NULL OR gate=%s)
        ORDER BY evaluated_at DESC,external_id LIMIT %s OFFSET %s
    """,(repo,gate,gate,limit,offset)).fetchall()
    return [{"run_id":r[0], "commit":r[1], "gate":r[2], "evaluated_at":r[3]} for r in rows]


@app.get('/api/v1/repositories/{repo}/runs/{run_id}')
@app.get('/api/v1/repositories/{repo}/runs/{run_id}/export')
def detail(repo: str,run_id: str,user=Depends(subject),conn=Depends(db)):
    repo=identifier(repo);repository(conn,user,repo)
    row=conn.execute('SELECT s.body FROM hosted_runs h JOIN appsec_runs s ON s.id=h.history_id WHERE repo_id=%s AND external_id=%s',(repo,run_id)).fetchone()
    if not row: raise HTTPException(404,'run unavailable')
    return dict(row[0],run_id=run_id)


@app.get('/api/v1/orgs/{org}/policies')
def policies(org: str,user=Depends(subject),conn=Depends(db),offset: int=Query(0,ge=0,le=10000),limit: int=Query(200,ge=1,le=200)):
    org=identifier(org);access(conn,user,org)
    return [{'id':str(r[0]),'policy':r[1],'created_at':r[2].isoformat()} for r in conn.execute('SELECT id,body,created_at FROM hosted_policies p WHERE org_id=%s AND NOT EXISTS(SELECT 1 FROM policy_publications x WHERE x.hosted_policy_id=p.id) ORDER BY created_at DESC,id LIMIT %s OFFSET %s',(org,limit,offset)).fetchall()]


@app.post('/api/v1/orgs/{org}/policies',status_code=201)
def policy_update(org: str,body: dict,user=Depends(subject),conn=Depends(db)):
    org=identifier(org);access(conn,user,org,'manage');check_policy(body)
    previous=conn.execute("SELECT id FROM hosted_policies WHERE org_id=%s AND body->>'application'=%s ORDER BY created_at DESC,id LIMIT 1",(org,body['application'])).fetchone()
    pid=str(uuid.uuid4());conn.execute('INSERT INTO hosted_policies(id,org_id,created_by,body) VALUES (%s,%s,%s,%s)',(pid,org,user,Jsonb(body)))
    audit_event(conn,org,user,'policy.modified' if previous else 'policy.created',pid,version=body['version'],previous_ref=str(previous[0]) if previous else None,new_ref=pid)
    return {'id':pid}


@app.get('/api/v1/repositories/{repo}/exceptions')
def reviews(repo: str,user=Depends(subject),conn=Depends(db),offset: int=Query(0,ge=0,le=10000),limit: int=Query(200,ge=1,le=200)):
    repo=identifier(repo);repository(conn,user,repo)
    return [{'id':str(r[0]),'exception':r[1],'status':r[2],'requested_by':r[3],'reviewed_by':r[4]} for r in conn.execute('SELECT id,body,status,requested_by,reviewed_by FROM exception_reviews WHERE repo_id=%s ORDER BY id LIMIT %s OFFSET %s',(repo,limit,offset)).fetchall()]


@app.post('/api/v1/repositories/{repo}/exceptions',status_code=201)
def request_exception(repo: str,body: dict,user=Depends(subject),conn=Depends(db)):
    repo=identifier(repo);org,identity=repository(conn,user,repo,'request')
    # Approver is generated on approval; a requester cannot claim someone else's approval.
    fields(body,['id','control','scope','owner','reason','expires_at'],'exception')
    snapshot=dict(body,repository=identity,approver='pending')
    exceptions({'version':1,'exceptions':[snapshot]})
    eid=str(uuid.uuid4())
    conn.execute("INSERT INTO exception_reviews(id,repo_id,requested_by,body,status) VALUES (%s,%s,%s,%s,'pending')",(eid,repo,user,Jsonb(snapshot)))
    audit_event(conn,org,user,'exception.requested',eid,control=body['control'])
    return {'id':eid}


@app.post('/api/v1/repositories/{repo}/exceptions/{review}/review')
def review_exception(repo: str,review: str,body: dict,user=Depends(subject),conn=Depends(db)):
    repo=identifier(repo);org,_=repository(conn,user,repo,'approve');fields(body,['approve'],'review')
    if type(body['approve']) is not bool: raise HTTPException(422,'approve must be boolean')
    row=conn.execute('SELECT requested_by,body,status FROM exception_reviews WHERE id=%s AND repo_id=%s FOR UPDATE',(identifier(review),repo)).fetchone()
    if not row: raise HTTPException(404,'exception unavailable')
    if row[0]==user: raise HTTPException(403,'self approval prohibited')
    if row[2]!='pending': raise HTTPException(409,'already reviewed')
    snapshot=dict(row[1],approver=user)
    conn.execute('UPDATE exception_reviews SET status=%s,reviewed_by=%s,reviewed_at=now(),body=%s WHERE id=%s',('approved' if body['approve'] else 'rejected',user,Jsonb(snapshot),review))
    audit_event(conn,org,user,'exception.approved' if body['approve'] else 'exception.rejected',review,previous_ref='pending',new_ref='approved' if body['approve'] else 'rejected')
    return {'reviewed':True}


@app.get('/api/v1/repositories/{repo}/credentials')
def credentials(repo: str,user=Depends(subject),conn=Depends(db)):
    repo=identifier(repo);repository(conn,user,repo,'manage')
    return [{'id':str(r[0]),'revoked':r[1] is not None} for r in conn.execute('SELECT id,revoked_at FROM ci_credentials WHERE repo_id=%s',(repo,)).fetchall()]


@app.get('/api/v1/repositories/{repo}/exceptions/export')
def approved_exceptions(repo: str,user=Depends(subject),conn=Depends(db)):
    repo=identifier(repo);repository(conn,user,repo)
    return {'version':1,'exceptions':[r[0] for r in conn.execute("SELECT body FROM exception_reviews WHERE repo_id=%s AND status='approved'",(repo,)).fetchall()]}


@app.get('/api/v1/orgs/{org}/policies/{policy_id}')
def policy_detail(org: str,policy_id: str,user=Depends(subject),conn=Depends(db)):
    org=identifier(org);access(conn,user,org)
    if conn.execute('SELECT 1 FROM policy_publications WHERE hosted_policy_id=%s AND org_id=%s',(identifier(policy_id),org)).fetchone():
        raise HTTPException(409,'advanced policy must be retrieved as a pinned bundle')
    row=conn.execute('SELECT body FROM hosted_policies WHERE org_id=%s AND id=%s',(org,identifier(policy_id))).fetchone()
    if not row: raise HTTPException(404,'policy unavailable')
    return row[0]


from fastapi.exceptions import RequestValidationError


@app.exception_handler(RequestValidationError)
async def bad_request(request, exc):
    return JSONResponse({'detail':'invalid request schema'},status_code=422)


@app.post('/api/v1/repositories/{repo}/credentials/{credential_id}/rotate',status_code=201)
def rotate(repo: str,credential_id: str,user=Depends(subject),conn=Depends(db)):
    repo=identifier(repo);repository(conn,user,repo,'manage')
    row=conn.execute('SELECT id,name,expires_at,scopes FROM ci_credentials WHERE id=%s AND repo_id=%s AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>now()) FOR UPDATE',(identifier(credential_id),repo)).fetchone()
    if not row: raise HTTPException(404,'active credential unavailable')
    conn.execute('UPDATE ci_credentials SET revoked_at=now() WHERE id=%s',(credential_id,))
    org,_=repository(conn,user,repo,'manage')
    audit_event(conn,org,user,'service_identity.rotated',credential_id)
    created=credential(repo,user,conn)
    conn.execute('UPDATE ci_credentials SET name=%s,expires_at=%s,scopes=%s WHERE id=%s',(row[1],row[2],row[3],created['id']))
    return created


@app.post('/api/v1/organizations',status_code=201)
def organization_create(body: dict,user=Depends(subject),conn=Depends(db)):
    if saas.enabled():raise HTTPException(409,'use SaaS signup or platform provisioning')
    fields(body,['name'],'organization')
    if type(body['name']) is not str or not re.fullmatch(r'[A-Za-z0-9_. -]{1,100}',body['name']): raise HTTPException(422,'invalid organization name')
    if current_settings().environment in ('staging','production') and not iam.platform_admin(conn,user):raise HTTPException(403,'platform administrator required')
    oid=str(uuid.uuid4())
    conn.execute('INSERT INTO organizations VALUES (%s,%s)',(oid,body['name']))
    conn.execute("INSERT INTO memberships VALUES (%s,%s,'admin')",(oid,user))
    audit_event(conn,oid,user,'organization.created',oid)
    return {'id':oid}


@app.get('/api/v1/orgs/{org}/memberships')
def memberships(org: str,user=Depends(subject),conn=Depends(db)):
    org=identifier(org);role=access(conn,user,org)
    if not iam.allowed(role,'members'): raise HTTPException(403,'administrator required')
    return [{'subject':r[0],'role':r[1]} for r in conn.execute('SELECT subject,role FROM memberships WHERE org_id=%s',(org,)).fetchall()]


@app.put('/api/v1/orgs/{org}/memberships')
def membership_update(org: str,body: dict,user=Depends(subject),conn=Depends(db)):
    org=identifier(org);role=access(conn,user,org,'members')
    if not iam.allowed(role,'members'): raise HTTPException(403,'administrator required')
    fields(body,['subject','role'],'membership')
    if type(body['subject']) is not str or not re.fullmatch(r'[A-Za-z0-9_.:@|-]{1,200}',body['subject']) or body['role'] not in iam.ORG_ROLES: raise HTTPException(422,'invalid membership')
    if body['subject']==user: raise HTTPException(409,'cannot change your own administrator membership')
    previous = conn.execute('SELECT role FROM memberships WHERE org_id=%s AND subject=%s FOR UPDATE', (org,body['subject'])).fetchone()
    conn.execute('INSERT INTO memberships VALUES (%s,%s,%s) ON CONFLICT (org_id,subject) DO UPDATE SET role=EXCLUDED.role',(org,body['subject'],body['role']))
    audit_event(conn,org,user,'membership.changed',body['subject'],role=body['role'],previous_ref=previous[0] if previous else None,new_ref=body['role'])
    return {'updated':True}

# Imported last so the router reuses the same identity/resource dependencies.
from .posture_api import router as posture_router
from .posture_api import webhooks as posture_webhooks

app.include_router(posture_router)
app.include_router(posture_webhooks)

from .operations_api import router as operations_router

app.include_router(operations_router)

from .administration_api import router as administration_router

app.include_router(administration_router)

from .policy_api import router as policy_workspace_router

app.include_router(policy_workspace_router)


from .policy_management import PolicyError


@app.exception_handler(PolicyError)
async def invalid_advanced_policy(request, exc):
    return JSONResponse({'detail':exc.diagnostic['path']+': '+exc.diagnostic['message'], 'diagnostics':[exc.diagnostic]}, status_code=422)

from .compliance_api import router as compliance_router

app.include_router(compliance_router)

from .analytics_api import router as analytics_router

app.include_router(analytics_router)

from .enterprise_api import router as enterprise_router

app.include_router(enterprise_router)

from .ai_api import router as ai_router

app.include_router(ai_router)

from .cloud_api import router as cloud_router

app.include_router(cloud_router)

from .developer_api import router as developer_router
from .public_contract import PublicContract

app.include_router(developer_router)
app.add_middleware(PublicContract)

from .plugin_api import router as plugin_router

app.include_router(plugin_router)

from .saas_api import router as saas_router

app.include_router(saas_router)

from .public_contract import install_openapi

install_openapi(app)
