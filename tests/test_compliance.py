import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

from fastapi import HTTPException
from pydantic import ValidationError

from appsec.compliance import EvidenceInput, Mapping, coverage, outcome
from appsec.compliance_api import authorized, report
from appsec.compliance_report import pdf
from appsec.compliance_storage import LocalObjects, S3Objects


class ComplianceTests(unittest.TestCase):
    def test_mapping_justification_and_control_validation(self):
        base={'requirement_id': 'r','control_id': 'django.hsts','application_id': 'a','coverage': 'not_applicable','owner': 'owner'}
        with self.assertRaises(ValidationError):Mapping(**base)
        self.assertEqual(Mapping(**base,justification='Service does not use Django').coverage,'not_applicable')
        with self.assertRaises(ValidationError):Mapping(**dict(base,control_id='unknown'),justification='excluded')

    def test_expiry_boundary_and_denominator(self):
        at=datetime(2026,12,5,tzinfo=UTC)
        evidence=[{'status':'approved','expires_at':at+timedelta(seconds=1)}]
        self.assertEqual(outcome('satisfied',evidence,at),'satisfied')
        self.assertEqual(outcome('satisfied',evidence,at+timedelta(seconds=1)),'evidence_expired')
        self.assertEqual(outcome('satisfied',[dict(evidence[0],status='pending')],at),'pending_review')
        self.assertEqual(coverage([{'outcome':'satisfied'},{'outcome':'not_applicable'},{'outcome':'unknown'}])['coverage_percent'],50)
        self.assertIsNone(coverage([{'outcome':'not_applicable'}])['coverage_percent'])

    def test_evidence_validation(self):
        at=datetime.now(UTC)
        base={'application_id': 'a','control_id': 'django.hsts','title': 'Synthetic','owner': 'owner','collected_at': at,'expires_at': at+timedelta(days=1),'retention_until': at+timedelta(days=2),'kind': 'manual'}
        with self.assertRaises(ValidationError):EvidenceInput(**base)
        self.assertEqual(EvidenceInput(**base,content='synthetic configuration').kind,'manual')
        with self.assertRaises(ValidationError):EvidenceInput(**dict(base,expires_at=at-timedelta(days=1)),content='data')

    def test_storage_integrity_and_pdf(self):
        with tempfile.TemporaryDirectory() as root:
            store=LocalObjects(root);key=store.put('org',b'synthetic')
            self.assertEqual(store.get('org',key),b'synthetic')
            with open(f'{root}/org/{key}','wb') as file:file.write(b'tamper')
            with self.assertRaises(ValueError):store.get('org',key)
        client=MagicMock();client.get_object.return_value={'Body':MagicMock(read=lambda:b'synthetic')}
        self.assertEqual(S3Objects(client,'bucket').get('org',key),b'synthetic')
        document=pdf('coverage',[{'section':'evidence','id':'synthetic','status':'approved'}])
        self.assertTrue(document.startswith(b'%PDF-1.4'))
        self.assertIn(b'Certification status: not determined',document)

    def test_scoped_auditor_and_report_formats(self):
        conn=MagicMock();conn.execute.return_value.fetchone.return_value=('application-a',)
        with patch('appsec.compliance_api.access',side_effect=HTTPException(403)):
            self.assertEqual(authorized(conn,'auditor','20000000-0000-0000-0000-000000000001',application='application-a'),'20000000-0000-0000-0000-000000000001')
            with self.assertRaises(HTTPException):authorized(conn,'auditor','20000000-0000-0000-0000-000000000001',application='application-b')
            with self.assertRaises(HTTPException):authorized(conn,'auditor','20000000-0000-0000-0000-000000000001')
        with patch('appsec.compliance_api.authorized',return_value='20000000-0000-0000-0000-000000000001'),patch('appsec.compliance_api.library',return_value=[]),patch('appsec.compliance_api.assessments',return_value=[]),patch('appsec.compliance_api.mappings',return_value=[]):
            args=('20000000-0000-0000-0000-000000000001','inventory')
            self.assertEqual(report(*args,format='json',user='auditor',conn=conn)['certification_status'],'not_determined')
            self.assertEqual(report(*args,format='csv',user='auditor',conn=conn).media_type,'text/csv')
            self.assertEqual(report(*args,format='pdf',user='auditor',conn=conn).media_type,'application/pdf')


import os


@unittest.skipUnless(os.environ.get('APPSEC_TEST_DATABASE_URL'),'disposable PostgreSQL required')
class ComplianceDatabaseTests(unittest.TestCase):
    def test_migration_tenant_links_review_and_immutable_assessment(self):
        import uuid

        from psycopg.errors import RaiseException

        from appsec.compliance import AssessmentInput, Framework, Requirement
        from appsec.compliance_api import (
            add_framework,
            add_requirement,
            assess,
            map_control,
        )
        from appsec.history import connect
        from appsec.migrations import upgrade, verify
        dsn=os.environ['APPSEC_TEST_DATABASE_URL']
        with connect(dsn) as conn:
            upgrade(conn);upgrade(conn);verify(conn)
            org=str(uuid.uuid4());other=str(uuid.uuid4());app=str(uuid.uuid4())
            conn.execute('INSERT INTO organizations VALUES (%s,%s),(%s,%s)',(org,'compliance-a',other,'compliance-b'))
            conn.execute('INSERT INTO memberships VALUES (%s,%s,%s)',(org,'manager','security_engineer'))
            conn.execute('INSERT INTO applications VALUES (%s,%s,%s)',(app,org,'synthetic'))
            from unittest.mock import patch
            with patch('appsec.compliance_api.access',return_value='security_engineer'):
                framework=add_framework(org,Framework(key='soc2',title='SOC 2',publisher='AICPA',edition='2017',reference_url='https://example.test',license_note='Metadata only'),user='manager',conn=conn)['id']
                requirement=add_requirement(org,framework,Requirement(domain='Security',reference='CC6.1',title='Logical access',source_url='https://example.test'),user='manager',conn=conn)['id']
                map_control(org,Mapping(requirement_id=requirement,control_id='django.hsts',application_id=app,coverage='partial',justification='Supporting configuration only',owner='manager'),user='manager',conn=conn)
                result=assess(org,AssessmentInput(requirement_id=requirement,application_id=app,evidence_ids=[],judgment='unknown',comment='No evidence'),user='manager',conn=conn)
                self.assertEqual(result['outcome'],'unknown')
                with self.assertRaises(HTTPException):add_requirement(other,framework,Requirement(domain='x',reference='x',title='x',source_url='https://example.test'),user='manager',conn=conn)
                with self.assertRaises(RaiseException),conn.transaction():conn.execute('DELETE FROM compliance_assessments WHERE id=%s',(result['id'],))
            conn.rollback()
