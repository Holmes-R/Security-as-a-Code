import copy
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from appsec import policy_management as pm
from appsec.core import InputError, canonical, digest
from appsec.policy_cli import main
from appsec.receipts import create, replay
from tests.test_policy_management import CONTEXT, document, run


class ReceiptTests(unittest.TestCase):
    def fixture(self):
        source=run()
        bundle={'version':2,'policy_bundle':pm.bundle([document()],CONTEXT),'max_age_seconds':{'django.hsts':3600}}
        return source,bundle,digest(canonical(bundle))

    def test_stale_receipt_and_offline_cli_agree(self):
        source,bundle,pin=self.fixture()
        self.assertEqual(source['decision']['gate'],'allow')
        receipt=create(source,bundle,pin,'2026-12-05T00:00:00Z')
        self.assertEqual(receipt['decision']['gate'],'block')
        self.assertIn('stale',receipt['decision']['results'][0]['reason'])
        self.assertEqual(replay(receipt,pin,'a'*40),receipt['decision'])
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'receipt.json';path.write_bytes(canonical(receipt))
            out=StringIO()
            with redirect_stdout(out):
                code=main(['replay-receipt','--run',str(path),'--pin',pin,'--commit','a'*40])
            self.assertEqual(code,1)
            self.assertEqual(json.loads(out.getvalue()),receipt['decision'])

    def test_wrong_commit_pin_and_decision_rejected(self):
        source,bundle,pin=self.fixture()
        receipt=create(source,bundle,pin,'2026-12-05T00:00:00Z')
        with self.assertRaises(InputError):replay(receipt,pin,'b'*40)
        with self.assertRaises(InputError):replay(receipt,'0'*64,'a'*40)
        altered=copy.deepcopy(receipt);altered['decision']['gate']='allow'
        with self.assertRaises(InputError):replay(altered)
        altered=copy.deepcopy(receipt);altered['target']['commit']='b'*40
        with self.assertRaises(InputError):replay(altered)

    def test_exact_freshness_boundary(self):
        source,bundle,pin=self.fixture()
        self.assertEqual(create(source,bundle,pin,'2026-12-04T01:00:00Z')['decision']['gate'],'allow')
        self.assertEqual(create(source,bundle,pin,'2026-12-04T01:00:01Z')['decision']['gate'],'block')


import os

from tests import test_saas_operations as operations


@unittest.skipUnless(os.environ.get('APPSEC_TEST_DATABASE_URL'), 'disposable PostgreSQL required')
class ReceiptHTTPTests(unittest.TestCase):
    setUp = operations.ProductDatabaseTests.setUp
    http_client = operations.ProductDatabaseTests.http_client

    def test_authenticated_receipt_retry_conflict_and_detail(self):
        import uuid

        from appsec.milestone2 import make_run
        source,bundle,pin=ReceiptTests().fixture()
        identity='receipt/'+uuid.uuid4().hex
        target=dict(source['target'],repository=identity)
        evidence=copy.deepcopy(source['evidence'])
        for item in evidence.values():item['repository']=identity
        source=make_run(source['run_id'],source['effective'],target,evidence,source['exceptions'],source['evaluated_at'])
        receipt=create(source,bundle,pin,'2026-12-05T00:00:00Z')
        client=self.http_client()
        app=client.post(f'/api/v1/orgs/{self.org}/applications',json={'name':'receipt','repository':identity}).json()
        repo=app['repository_id']
        token=client.post(f'/api/v1/repositories/{repo}/credentials').json()['token']
        headers={'Authorization':'Bearer '+token}
        self.assertEqual(client.post('/api/v1/ci/runs',json=receipt,headers=headers).status_code,403)
        registered=client.put(f'/api/v1/repositories/{repo}/policy-pin',json={'pin':pin,'bundle':bundle})
        self.assertEqual(registered.status_code,200,registered.text)
        for _ in range(2):
            response=client.post('/api/v1/ci/runs',json=receipt,headers=headers)
            self.assertEqual(response.status_code,200,response.text)
            self.assertEqual(response.json()['gate'],'block')
        detail=client.get(f'/api/v1/repositories/{repo}/runs/'+receipt['run_id']).json()
        self.assertEqual(detail,receipt)
        changed=create(source,bundle,pin,'2026-12-05T01:00:00Z')
        self.assertEqual(client.post('/api/v1/ci/runs',json=changed,headers=headers).status_code,409)
        wrong=copy.deepcopy(receipt);wrong['target']['commit']='b'*40
        self.assertEqual(client.post('/api/v1/ci/runs',json=wrong,headers=headers).status_code,422)
