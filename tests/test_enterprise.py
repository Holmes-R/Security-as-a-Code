import unittest
from unittest.mock import MagicMock, patch

from fastapi import HTTPException

from appsec.enterprise import (
    CATALOG,
    Connector,
    HTTPTransport,
    MockTransport,
    ProviderError,
)
from appsec.enterprise_api import Event, enqueue
from appsec.enterprise_identity import synchronize


class EnterpriseTests(unittest.TestCase):
    def test_every_connector_contract(self):
        for kind,caps in CATALOG.items():
            with self.subTest(kind=kind):
                transport=MockTransport();provider=Connector(kind,transport,'synthetic/repo')
                operation='notify' if 'notify' in caps else 'repository' if 'repository' in caps else 'groups' if 'groups' in caps else 'issue'
                result=provider.execute(operation,{'event':'evaluation.failed','reference':'finding-1'},'key')
                self.assertTrue(result)
                self.assertEqual(provider.execute(operation,{'event':'evaluation.failed','reference':'finding-1'},'key'),result)

    def test_unavailable_timeout_revocation_and_redaction(self):
        for code,retryable in [('timeout',True),('provider_unavailable',True),('authorization_revoked',False)]:
            provider=Connector('slack',MockTransport(failure=ProviderError(code,retryable)),'channel')
            with self.assertRaises(ProviderError) as caught:provider.execute('notify',{'event':'evaluation.failed','reference':'run'},'id')
            self.assertEqual(caught.exception.retryable,retryable)
        transport=MockTransport();provider=Connector('slack',transport,'channel')
        provider.execute('notify',{'event':'evaluation.failed','reference':'run','match':'DO_NOT_EXPORT'},'id')
        self.assertNotIn('DO_NOT_EXPORT',str(transport.calls))

    def test_verified_closure_and_capabilities(self):
        provider=Connector('github-issues',MockTransport(),'sandbox/repo')
        with self.assertRaises(ProviderError):provider.execute('close',{'reference':'finding','ticket':'1'},'id')
        self.assertEqual(provider.execute('close',{'reference':'finding','ticket':'1','verification':'pass'},'id')['status'],'delivered')
        with self.assertRaises(ProviderError):Connector('gitlab',MockTransport(),'sandbox').execute('issue',{},'id')

    def test_endpoint_validation_and_secret_reference(self):
        for url in ['http://example.test','https://user:secret@example.test','https://example.test?secret=x']:
            with self.assertRaises(ValueError):HTTPTransport(url,'TOKEN_REF')
        with patch('appsec.enterprise.secret',return_value=''),self.assertRaises(ProviderError):HTTPTransport('https://example.test','TOKEN_REF').request('GET','/test')

    def test_duplicate_and_cross_tenant_denial(self):
        org='20000000-0000-0000-0000-000000000001';conn=MagicMock()
        event=Event(key='one',event='evaluation.failed',operation='notify',reference='run')
        with patch('appsec.enterprise_api.scope',return_value=org),patch('appsec.enterprise_api.connection',return_value=('slack','sandbox',True,'manager',['evaluation.failed'])):
            conn.execute.return_value.fetchone.return_value=('id',{'event':'evaluation.failed','reference':'run','requested_by':'manager'},'notify')
            self.assertTrue(enqueue(org,'id',event,user='manager',conn=conn)['duplicate'])
            conn.execute.return_value.fetchone.return_value=('id',{'reference':'different'},'notify')
            with self.assertRaises(HTTPException) as caught:enqueue(org,'id',event,user='manager',conn=conn)
            self.assertEqual(caught.exception.status_code,409)
        with patch('appsec.enterprise_api.scope',side_effect=HTTPException(403)),self.assertRaises(HTTPException):enqueue(org,'id',event,user='outsider',conn=conn)

    def test_identity_mapping_no_platform_escalation(self):
        with self.assertRaises(ValueError):synchronize(MagicMock(),'org',{'subject':['admins']},{'admins':'platform_admin'})
        with self.assertRaises(ValueError):synchronize(MagicMock(),'org',{'subject':['dev','audit']},{'dev':'developer','audit':'auditor'})
