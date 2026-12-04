"""Hosted boundary: authenticated tenants, scoped CI ingestion, append-only history."""
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import secrets
import uuid
from contextlib import asynccontextmanager

import jwt
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from psycopg.types.json import Jsonb

from .core import InputError, canonical, fields, target
from .history import connect, migrate, ingest
from .milestone2 import check_policy, exceptions, make_run, replay

log = logging.getLogger('appsec.api')
log.setLevel(logging.INFO)
log.addHandler(logging.StreamHandler())
log.propagate = False


def db():
    with connect(os.environ['APPSEC_DATABASE_URL']) as conn:
        yield conn


def hosted_migrate(conn):
    migrate(conn)
    with conn.transaction():
        conn.execute('SELECT pg_advisory_xact_lock(7823452)')
        conn.execute((Path(__file__).parent/'migrations/002_hosted.sql').read_text())
        conn.execute((Path(__file__).parent/'migrations/003_posture.sql').read_text())


@asynccontextmanager
async def lifespan(app):
    with connect(os.environ['APPSEC_DATABASE_URL']) as conn: hosted_migrate(conn)
    yield


app = FastAPI(title='Security-as-Code', version='3', lifespan=lifespan)


@app.middleware('http')
async def safe_logging(request, call_next):
    # Never log URL parameters, request bodies, headers, native tool output or exception text.
    request_id = str(uuid.uuid4())
    if request.method in ('POST','PUT','PATCH','DELETE'):
        origin=request.headers.get('origin')
        if origin and origin != os.environ.get('PUBLIC_URL','http://localhost:4180'):
            return JSONResponse({'detail':'origin not allowed'},status_code=403)
        if len(await request.body()) > 2 * 1024 * 1024:
            return JSONResponse({'detail':'payload too large'},status_code=413)
    try:
        response = await call_next(request)
    except Exception:
        response = JSONResponse({'detail':'internal operation failed','request_id':request_id},status_code=500)
    log.info(json.dumps({'event':'request','request_id':request_id,'method':request.method,'status':response.status_code}))
    response.headers['X-Request-ID'] = request_id
    response.headers['Cache-Control'] = 'no-store'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response


@app.exception_handler(InputError)
async def invalid(request, exc):
    return JSONResponse({'detail':'invalid policy, snapshot or run contract'},status_code=422)


_jwks = None


def subject(request: Request):
    global _jwks
    # oauth2-proxy supplies its validated access token. Revalidate it independently.
    token = request.headers.get('x-forwarded-access-token','')
    if not token: raise HTTPException(401,'sign in required')
    try:
        if _jwks is None: _jwks = jwt.PyJWKClient(os.environ['OIDC_JWKS_URL'])
        claims = jwt.decode(token,_jwks.get_signing_key_from_jwt(token).key,algorithms=['RS256'],issuer=os.environ['OIDC_ISSUER'],options={'require':['exp','iat','sub','iss'],'verify_aud':False})
        # Keycloak authorized party must be this application's OIDC client.
        if claims.get('azp') != os.environ['OIDC_CLIENT_ID']: raise ValueError()
        return claims['sub']
    except Exception: raise HTTPException(401,'invalid identity') from None


def access(conn, user, org, permission='read'):
    row = conn.execute('SELECT role FROM memberships WHERE org_id=%s AND subject=%s',(org,user)).fetchone()
    permitted = {'read':{'developer','manager','approver','admin'},'manage':{'manager','admin'},'approve':{'approver','admin'}}
    if not row or row[0] not in permitted[permission]: raise HTTPException(403,'organization permission required')
    return row[0]


def repository(conn, user, repo, permission='read'):
    row = conn.execute('SELECT a.org_id,r.identity FROM repositories r JOIN applications a ON a.id=r.app_id WHERE r.id=%s',(repo,)).fetchone()
    if not row: raise HTTPException(404,'repository unavailable')
    access(conn,user,row[0],permission)
    return row


def identifier(value):
    try: return str(uuid.UUID(value))
    except (ValueError,TypeError,AttributeError): raise HTTPException(422,'invalid resource identifier') from None


@app.get('/health/live')
def live(): return {'status':'ok'}


@app.get('/health/ready')
def ready(conn=Depends(db)):
    conn.execute('SELECT 1'); return {'status':'ready'}


@app.get('/api/v1/me')
def me(user=Depends(subject),conn=Depends(db)):
    rows=conn.execute('SELECT o.id,o.name,m.role FROM memberships m JOIN organizations o ON o.id=m.org_id WHERE subject=%s ORDER BY o.name',(user,)).fetchall()
    return {'subject':user,'organizations':[{'id':str(r[0]),'name':r[1],'role':r[2]} for r in rows]}


@app.get('/api/v1/orgs/{org}/applications')
def applications(org: str,user=Depends(subject),conn=Depends(db)):
    org=identifier(org);access(conn,user,org)
    rows=conn.execute('SELECT a.id,a.name,r.id,r.identity FROM applications a LEFT JOIN repositories r ON r.app_id=a.id WHERE a.org_id=%s ORDER BY a.name',(org,)).fetchall()
    return [{'id':str(r[0]),'name':r[1],'repository_id':str(r[2]) if r[2] else None,'repository':r[3]} for r in rows]


@app.post('/api/v1/orgs/{org}/applications',status_code=201)
def register(org: str,body: dict,user=Depends(subject),conn=Depends(db)):
    org=identifier(org);access(conn,user,org,'manage');fields(body,['name','repository'],'application')
    if type(body['name']) is not str or not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}',body['name']): raise HTTPException(422,'invalid name')
    target(body['repository'],'a'*40)
    aid,rid=str(uuid.uuid4()),str(uuid.uuid4())
    if conn.execute('SELECT 1 FROM repositories WHERE identity=%s',(body['repository'],)).fetchone(): raise HTTPException(409,'repository already registered')
    conn.execute('INSERT INTO applications VALUES (%s,%s,%s)',(aid,org,body['name']))
    conn.execute('INSERT INTO repositories VALUES (%s,%s,%s)',(rid,aid,body['repository']))
    return {'id':aid,'repository_id':rid}


@app.post('/api/v1/repositories/{repo}/credentials',status_code=201)
def credential(repo: str,user=Depends(subject),conn=Depends(db)):
    repo=identifier(repo);repository(conn,user,repo,'manage')
    cid=str(uuid.uuid4()); token=secrets.token_urlsafe(48)
    conn.execute('INSERT INTO ci_credentials(id,repo_id,token_hash) VALUES (%s,%s,%s)',(cid,repo,hashlib.sha256(token.encode()).hexdigest()))
    return {'id':cid,'token':token,'note':'shown once; revoke old credential after updating CI'}


@app.delete('/api/v1/repositories/{repo}/credentials/{credential_id}')
def revoke(repo: str,credential_id: str,user=Depends(subject),conn=Depends(db)):
    repo=identifier(repo);repository(conn,user,repo,'manage')
    conn.execute('UPDATE ci_credentials SET revoked_at=COALESCE(revoked_at,now()) WHERE id=%s AND repo_id=%s',(identifier(credential_id),repo))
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
    row=conn.execute('SELECT c.repo_id,r.identity FROM ci_credentials c JOIN repositories r ON r.id=c.repo_id WHERE token_hash=%s AND revoked_at IS NULL FOR UPDATE OF c',(hashed,)).fetchone()
    if not row: raise HTTPException(401,'invalid or revoked CI credential')
    try: validate_run(body)
    except (KeyError,TypeError,ValueError,RecursionError): raise HTTPException(422,'invalid run contract') from None
    if body['target']['repository']!=row[1] or any(e is not None and e['repository']!=row[1] for e in body['evidence'].values()): raise HTTPException(403,'credential repository mismatch')
    # Every uploaded approval must have been approved for this registered repository.
    # Historical snapshots remain valid even after expiry; replay uses the original time.
    for approval in body['exceptions']['exceptions']:
        known=conn.execute("SELECT 1 FROM exception_reviews WHERE repo_id=%s AND status='approved' AND body=%s",(row[0],Jsonb(approval))).fetchone()
        if not known: raise HTTPException(403,'unrecognized approval snapshot')
    rid=str(row[0]);external=body['run_id'];internal=str(uuid.uuid5(uuid.NAMESPACE_URL,rid+':'+external))
    saved=dict(body,run_id=internal)
    try: ingest(conn,saved)
    except InputError: raise HTTPException(409,'run ID conflicts with stored content') from None
    conn.execute('INSERT INTO hosted_runs VALUES (%s,%s,%s) ON CONFLICT DO NOTHING',(rid,external,internal))
    return {'repository_id':rid,'run_id':external,'gate':body['decision']['gate']}


@app.get('/api/v1/repositories/{repo}/runs')
def runs(repo: str,user=Depends(subject),conn=Depends(db)):
    repo=identifier(repo);repository(conn,user,repo)
    rows=conn.execute("SELECT h.external_id,s.body->'target'->>'commit',s.body->'decision'->>'gate',s.body->>'evaluated_at' FROM hosted_runs h JOIN appsec_runs s ON s.id=h.history_id WHERE repo_id=%s ORDER BY s.body->>'evaluated_at' DESC LIMIT 200",(repo,)).fetchall()
    return [{'run_id':r[0],'commit':r[1],'gate':r[2],'evaluated_at':r[3]} for r in rows]


@app.get('/api/v1/repositories/{repo}/runs/{run_id}')
@app.get('/api/v1/repositories/{repo}/runs/{run_id}/export')
def detail(repo: str,run_id: str,user=Depends(subject),conn=Depends(db)):
    repo=identifier(repo);repository(conn,user,repo)
    row=conn.execute('SELECT s.body FROM hosted_runs h JOIN appsec_runs s ON s.id=h.history_id WHERE repo_id=%s AND external_id=%s',(repo,run_id)).fetchone()
    if not row: raise HTTPException(404,'run unavailable')
    return dict(row[0],run_id=run_id)


@app.get('/api/v1/orgs/{org}/policies')
def policies(org: str,user=Depends(subject),conn=Depends(db)):
    org=identifier(org);access(conn,user,org)
    return [{'id':str(r[0]),'policy':r[1],'created_at':r[2].isoformat()} for r in conn.execute('SELECT id,body,created_at FROM hosted_policies WHERE org_id=%s ORDER BY created_at DESC',(org,)).fetchall()]


@app.post('/api/v1/orgs/{org}/policies',status_code=201)
def policy_update(org: str,body: dict,user=Depends(subject),conn=Depends(db)):
    org=identifier(org);access(conn,user,org,'manage');check_policy(body)
    pid=str(uuid.uuid4());conn.execute('INSERT INTO hosted_policies(id,org_id,created_by,body) VALUES (%s,%s,%s,%s)',(pid,org,user,Jsonb(body)))
    return {'id':pid}


@app.get('/api/v1/repositories/{repo}/exceptions')
def reviews(repo: str,user=Depends(subject),conn=Depends(db)):
    repo=identifier(repo);repository(conn,user,repo)
    return [{'id':str(r[0]),'exception':r[1],'status':r[2],'requested_by':r[3],'reviewed_by':r[4]} for r in conn.execute('SELECT id,body,status,requested_by,reviewed_by FROM exception_reviews WHERE repo_id=%s ORDER BY id',(repo,)).fetchall()]


@app.post('/api/v1/repositories/{repo}/exceptions',status_code=201)
def request_exception(repo: str,body: dict,user=Depends(subject),conn=Depends(db)):
    repo=identifier(repo);org,identity=repository(conn,user,repo)
    # Approver is generated on approval; a requester cannot claim someone else's approval.
    fields(body,['id','control','scope','owner','reason','expires_at'],'exception')
    snapshot=dict(body,repository=identity,approver='pending')
    exceptions({'version':1,'exceptions':[snapshot]})
    eid=str(uuid.uuid4())
    conn.execute("INSERT INTO exception_reviews(id,repo_id,requested_by,body,status) VALUES (%s,%s,%s,%s,'pending')",(eid,repo,user,Jsonb(snapshot)))
    return {'id':eid}


@app.post('/api/v1/repositories/{repo}/exceptions/{review}/review')
def review_exception(repo: str,review: str,body: dict,user=Depends(subject),conn=Depends(db)):
    repo=identifier(repo);repository(conn,user,repo,'approve');fields(body,['approve'],'review')
    if type(body['approve']) is not bool: raise HTTPException(422,'approve must be boolean')
    row=conn.execute('SELECT requested_by,body,status FROM exception_reviews WHERE id=%s AND repo_id=%s FOR UPDATE',(identifier(review),repo)).fetchone()
    if not row: raise HTTPException(404,'exception unavailable')
    if row[0]==user: raise HTTPException(403,'self approval prohibited')
    if row[2]!='pending': raise HTTPException(409,'already reviewed')
    snapshot=dict(row[1],approver=user)
    conn.execute('UPDATE exception_reviews SET status=%s,reviewed_by=%s,reviewed_at=now(),body=%s WHERE id=%s',('approved' if body['approve'] else 'rejected',user,Jsonb(snapshot),review))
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
    row=conn.execute('SELECT id FROM ci_credentials WHERE id=%s AND repo_id=%s AND revoked_at IS NULL FOR UPDATE',(identifier(credential_id),repo)).fetchone()
    if not row: raise HTTPException(404,'active credential unavailable')
    conn.execute('UPDATE ci_credentials SET revoked_at=now() WHERE id=%s',(credential_id,))
    return credential(repo,user,conn)


@app.post('/api/v1/organizations',status_code=201)
def organization_create(body: dict,user=Depends(subject),conn=Depends(db)):
    fields(body,['name'],'organization')
    if type(body['name']) is not str or not re.fullmatch(r'[A-Za-z0-9_. -]{1,100}',body['name']): raise HTTPException(422,'invalid organization name')
    oid=str(uuid.uuid4())
    conn.execute('INSERT INTO organizations VALUES (%s,%s)',(oid,body['name']))
    conn.execute("INSERT INTO memberships VALUES (%s,%s,'admin')",(oid,user))
    return {'id':oid}


@app.get('/api/v1/orgs/{org}/memberships')
def memberships(org: str,user=Depends(subject),conn=Depends(db)):
    org=identifier(org);role=access(conn,user,org)
    if role!='admin': raise HTTPException(403,'administrator required')
    return [{'subject':r[0],'role':r[1]} for r in conn.execute('SELECT subject,role FROM memberships WHERE org_id=%s',(org,)).fetchall()]


@app.put('/api/v1/orgs/{org}/memberships')
def membership_update(org: str,body: dict,user=Depends(subject),conn=Depends(db)):
    org=identifier(org);role=access(conn,user,org)
    if role!='admin': raise HTTPException(403,'administrator required')
    fields(body,['subject','role'],'membership')
    if type(body['subject']) is not str or not re.fullmatch(r'[A-Za-z0-9_.:@|-]{1,200}',body['subject']) or body['role'] not in ('developer','manager','approver','admin'): raise HTTPException(422,'invalid membership')
    if body['subject']==user: raise HTTPException(409,'cannot change your own administrator membership')
    conn.execute('INSERT INTO memberships VALUES (%s,%s,%s) ON CONFLICT (org_id,subject) DO UPDATE SET role=EXCLUDED.role',(org,body['subject'],body['role']))
    return {'updated':True}

# Imported last so the router reuses the same identity/resource dependencies.
from .posture_api import router as posture_router, webhooks as posture_webhooks
app.include_router(posture_router)
app.include_router(posture_webhooks)
