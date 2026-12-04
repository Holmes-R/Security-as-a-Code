"""Contract tests run locally; PostgreSQL API tests require a disposable database."""
import copy
import importlib.util
import os
import unittest
from pathlib import Path

AVAILABLE=all(importlib.util.find_spec(x) for x in ['fastapi','httpx','jwt','psycopg'])
if AVAILABLE:
    from fastapi.testclient import TestClient
    from fastapi import HTTPException
    from appsec.hosted import app, subject, db, validate_run, access, hosted_migrate
    from appsec.core import InputError
    from test_milestone2 import run


@unittest.skipUnless(AVAILABLE,'install appsec[web,test-web]')
class HostedContracts(unittest.TestCase):
    def test_sanitized_contract(self):
        original=run(); self.assertEqual(validate_run(original),original)
        for mutate in [lambda r:r.update(snippet='SYNTHETIC_SECRET'), lambda r:r['evidence']['secrets.no_findings'].update(Secret='SYNTHETIC_SECRET'),lambda r:r['decision'].update(gate='allow-forged')]:
            bad=copy.deepcopy(original);mutate(bad)
            with self.assertRaises((InputError,KeyError)):validate_run(bad)

    def test_identity_token_verification(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        import jwt
        from cryptography.hazmat.primitives.asymmetric import rsa
        from starlette.requests import Request
        import time
        import appsec.hosted as hosted
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        claims={'iss':'https://identity.example/realm','sub':'person','iat':int(time.time()),'exp':int(time.time())+60,'azp':'appsec'}
        class Keys:
            def get_signing_key_from_jwt(self,token):return SimpleNamespace(key=key.public_key())
        with patch.object(hosted,'_jwks',Keys()),patch.dict(os.environ,{'OIDC_ISSUER':claims['iss'],'OIDC_CLIENT_ID':'appsec'}):
            for updates,valid in [({},True),({'azp':'other'},False),({'exp':1},False),({'iss':'https://wrong.example'},False)]:
                token=jwt.encode(dict(claims,**updates),key,algorithm='RS256')
                request=Request({'type':'http','headers':[(b'x-forwarded-access-token',token.encode())]})
                if valid:self.assertEqual(subject(request),'person')
                else:
                    with self.assertRaises(HTTPException):subject(request)

    def test_role_matrix(self):
        class Connection:
            def __init__(self,role):self.role=role
            def execute(self,*args):return self
            def fetchone(self):return (self.role,) if self.role else None
        for role in ['developer','manager','approver','admin',None]:
            for perm,roles in [('read',['developer','manager','approver','admin']),('manage',['manager','admin']),('approve',['approver','admin'])]:
                if role in roles:self.assertEqual(access(Connection(role),'subject','org',perm),role)
                else:
                    with self.assertRaises(HTTPException):access(Connection(role),'subject','org',perm)

    def test_anonymous_identity(self):
        from starlette.requests import Request
        with self.assertRaises(HTTPException) as result:
            subject(Request({'type':'http','headers':[]}))
        self.assertEqual(result.exception.status_code,401)


@unittest.skipUnless(AVAILABLE and os.environ.get('APPSEC_TEST_DATABASE_URL'),'disposable PostgreSQL required')
class HostedPostgres(unittest.TestCase):
    def setUp(self):
        from appsec.history import connect
        self.conn=connect(os.environ['APPSEC_TEST_DATABASE_URL']);hosted_migrate(self.conn);self.conn.commit()
        self.addCleanup(self.conn.close)
        self.org='30000000-0000-0000-0000-000000000001';self.other='30000000-0000-0000-0000-000000000002'
        for oid in [self.org,self.other]:self.conn.execute('INSERT INTO organizations VALUES (%s,%s) ON CONFLICT DO NOTHING',(oid,oid))
        for who,org,role in [('admin',self.org,'admin'),('dev',self.org,'developer'),('approver',self.org,'approver'),('outside',self.other,'admin')]:
            self.conn.execute('INSERT INTO memberships VALUES (%s,%s,%s) ON CONFLICT DO NOTHING',(org,who,role))
        self.conn.commit()
        def database():yield self.conn
        app.dependency_overrides[db]=database
        self.addCleanup(app.dependency_overrides.clear)
        self.client=TestClient(app);self.login('admin')

    def login(self,name):app.dependency_overrides[subject]=lambda:name

    def test_tenant_ci_and_roles(self):
        import uuid
        registered=self.client.post(f'/api/v1/orgs/{self.org}/applications',json={'name':'test-'+uuid.uuid4().hex,'repository':'test/'+uuid.uuid4().hex})
        self.assertEqual(registered.status_code,201,registered.text)
        repo=registered.json()['repository_id']
        cred=self.client.post(f'/api/v1/repositories/{repo}/credentials').json()
        original=run(); original['exceptions']={'version':1,'exceptions':[]}
        from appsec.milestone2 import make_run
        from appsec.core import target
        identity=self.conn.execute('SELECT identity FROM repositories WHERE id=%s',(repo,)).fetchone()[0]
        t=target(identity,'a'*40)
        obs=copy.deepcopy(original['evidence'])
        for e in obs.values():e['repository']=identity
        original=make_run('blocked',original['effective'],t,obs,original['exceptions'],original['evaluated_at'])
        headers={'Authorization':'Bearer '+cred['token']}
        self.assertEqual(self.client.post('/api/v1/ci/runs',json=original,headers=headers).status_code,200)
        self.assertEqual(self.client.post('/api/v1/ci/runs',json=original,headers=headers).status_code,200)
        conflict=copy.deepcopy(original);conflict['evaluated_at']='2026-12-03T00:00:00+00:00'
        self.assertEqual(self.client.post('/api/v1/ci/runs',json=conflict,headers=headers).status_code,409)
        wrong=run();wrong['exceptions']={'version':1,'exceptions':[]}
        wrong=make_run('wrong',wrong['effective'],wrong['target'],wrong['evidence'],wrong['exceptions'],wrong['evaluated_at'])
        self.assertEqual(self.client.post('/api/v1/ci/runs',json=wrong,headers=headers).status_code,403)
        self.login('outside')
        for path in [f'/orgs/{self.org}/applications',f'/orgs/{self.org}/policies',f'/repositories/{repo}/runs',f'/repositories/{repo}/runs/blocked',f'/repositories/{repo}/runs/blocked/export',f'/repositories/{repo}/exceptions']:
            self.assertEqual(self.client.get('/api/v1'+path).status_code,403,path)
        self.assertEqual(self.client.post(f'/api/v1/repositories/{repo}/credentials').status_code,403)
        self.login('dev')
        self.assertEqual(self.client.get(f'/api/v1/repositories/{repo}/runs/blocked').status_code,200)
        self.assertEqual(self.client.post(f'/api/v1/orgs/{self.org}/policies',json=original['effective']['policy']).status_code,403)
        request={'id':'REQ-'+uuid.uuid4().hex,'control':'semgrep.severity_threshold','scope':'committed-tree','owner':'team','reason':'remediation','expires_at':'2030-01-01T00:00:00Z'}
        review=self.client.post(f'/api/v1/repositories/{repo}/exceptions',json=request).json()['id']
        path=f'/api/v1/repositories/{repo}/exceptions/{review}/review'
        self.assertEqual(self.client.post(path,json={'approve':True}).status_code,403)
        self.login('approver');self.assertEqual(self.client.post(path,json={'approve':True}).status_code,200)
        self.assertEqual(self.client.post(f'/api/v1/orgs/{self.org}/policies',json=original['effective']['policy']).status_code,403)
        self.login('admin');self.assertEqual(self.client.post(f'/api/v1/orgs/{self.org}/policies',json=original['effective']['policy']).status_code,201)
        self.client.delete(f'/api/v1/repositories/{repo}/credentials/{cred["id"]}')
        self.assertEqual(self.client.post('/api/v1/ci/runs',json=original,headers=headers).status_code,401)
