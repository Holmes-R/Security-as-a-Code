import os
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch
import uuid
from test_hosted import AVAILABLE
from test_posture import policy
if AVAILABLE:
    import test_hosted as hosted_tests
    from appsec import posture_api


@unittest.skipUnless(AVAILABLE and os.environ.get('APPSEC_TEST_DATABASE_URL'),'disposable PostgreSQL required')
class PostureDatabaseTests(unittest.TestCase):
    setUp=hosted_tests.HostedPostgres.setUp if AVAILABLE else lambda self:None
    login=hosted_tests.HostedPostgres.login if AVAILABLE else lambda *args:None

    def test_schedule_authorization_and_deduplication(self):
        self.login('admin')
        response=self.client.post(f'/api/v1/orgs/{self.org}/applications',json={'name':'posture-'+uuid.uuid4().hex,'repository':'posture/'+uuid.uuid4().hex})
        self.assertEqual(response.status_code,201,response.text)
        repo=response.json()['repository_id']
        published=self.client.post(f'/api/v1/orgs/{self.org}/policies',json=policy()).json()['id']
        provider=type('Provider',(),{'head':lambda _: 'a'*40,'read':lambda *args:'SECURE_HSTS_SECONDS = 0\n'})()
        root=f'/api/v1/repositories/{repo}/posture'
        with patch.object(posture_api,'configured',return_value=provider):
            self.login('dev')
            self.assertEqual(self.client.put(root+'/staging',json={'policy_id':published,'integration':'trusted','interval':3600}).status_code,403)
            self.login('admin')
            r=self.client.put(root+'/staging',json={'policy_id':published,'integration':'trusted','interval':3600})
            self.assertEqual(r.status_code,200,r.text)
            self.assertEqual(self.client.post(root+'/staging/evaluate').status_code,200)
            first=self.client.get(root+'/staging').json()
            self.client.post(root+'/staging/evaluate')
            second=self.client.get(root+'/staging').json()
            self.assertEqual(len(second['findings']),1)
            self.assertEqual(len(first['runs']),len(second['runs']))
            self.assertEqual(self.conn.execute('SELECT count(*) FROM posture_observations WHERE repo_id=%s',(repo,)).fetchone()[0],1)
            self.login('outside')
            for path in [root,root+'/staging']:
                self.assertEqual(self.client.get(path).status_code,403)
            self.assertEqual(self.client.post(root+'/staging/evaluate').status_code,403)


@unittest.skipUnless(AVAILABLE,'web dependencies required')
class WebhookAuthenticationTests(unittest.TestCase):
    def test_raw_body_signature_and_tampering(self):
        import hmac,hashlib
        from fastapi import HTTPException
        raw=b'{"number":7}'
        signature='sha256='+hmac.new(b'local-key',raw,hashlib.sha256).hexdigest()
        posture_api.authenticate_delivery(raw,signature,'local-key')
        for payload,key in [(raw+b' ', 'local-key'),(raw,'wrong'),(raw,'')]:
            with self.assertRaises(HTTPException):posture_api.authenticate_delivery(payload,signature,key)
