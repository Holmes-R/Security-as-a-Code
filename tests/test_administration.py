"""Administration contracts, including authorization before writes and replay-safe invitation acceptance."""

import unittest
from unittest.mock import MagicMock, patch

from fastapi import HTTPException
from pydantic import ValidationError

from appsec.administration_api import (
    ApplicationPermissions,
    InvitationInput,
    accept,
    invite,
    restrict_application,
)
from appsec.hosted import app, repository
from appsec.telemetry import otlp_span

ORG = '20000000-0000-0000-0000-000000000001'
ID = '20000000-0000-0000-0000-000000000002'


class AdministrationTests(unittest.TestCase):
    def test_typed_invitation_contract(self):
        for change in ({'role':'platform_admin'}, {'expires_at':'2020-01-01T00:00:00Z'}, {'expires_at':'2099-01-01'}, {'extra':'secret'}, {'subject':123}):
            data = {'subject':'oidc-subject','role':'developer','expires_at':'2099-01-01T00:00:00Z'} | change
            with self.assertRaises(ValidationError):
                InvitationInput(**data)
        schema = app.openapi()
        self.assertIn('/api/v1/orgs/{org}/invitations', schema['paths'])
        self.assertEqual(schema['components']['schemas']['InvitationInput']['additionalProperties'], False)

    def test_denied_invitation_never_writes(self):
        conn = MagicMock()
        body = InvitationInput(subject='dev',role='developer',expires_at='2099-01-01T00:00:00Z')
        with patch('appsec.administration_api.access', side_effect=HTTPException(403)), self.assertRaises(HTTPException):
            invite(ORG,body,user='outsider',conn=conn)
        conn.execute.assert_not_called()

    def test_expiry_wrong_subject_revocation_and_retry(self):
        for row, actor, code in [((ORG,'dev','developer','pending',False,'admin'),'dev',409),((ORG,'dev','developer','pending',True,'admin'),'other',404),((ORG,'dev','developer','revoked',True,'admin'),'dev',409)]:
            conn = MagicMock();conn.execute.return_value.fetchone.return_value=row
            with self.assertRaises(HTTPException) as error:
                accept(ID,user=actor,conn=conn)
            self.assertEqual(error.exception.status_code,code)
            self.assertEqual(conn.execute.call_count,1)
        conn = MagicMock();conn.execute.return_value.fetchone.return_value=(ORG,'dev','developer','accepted',False,'admin')
        self.assertEqual(accept(ID,user='dev',conn=conn).status,'accepted')
        self.assertEqual(conn.execute.call_count,1)

    def test_inviter_permission_rechecked(self):
        conn=MagicMock();conn.execute.return_value.fetchone.return_value=(ORG,'dev','developer','pending',True,'former-admin')
        with patch('appsec.administration_api.access',side_effect=HTTPException(403)), self.assertRaises(HTTPException):
            accept(ID,user='dev',conn=conn)
        self.assertEqual(conn.execute.call_count,1)

    def test_application_restrictions_cannot_grant_org_permission(self):
        conn=MagicMock();conn.execute.return_value.fetchone.side_effect=[(ORG,'owner/repo'),(['read'],)]
        with patch('appsec.hosted.access',return_value='developer'):
            with self.assertRaises(HTTPException) as error:repository(conn,'dev',ID,'manage')
            self.assertEqual(error.exception.status_code,403)
        conn=MagicMock();conn.execute.return_value.fetchone.return_value=None
        with patch('appsec.administration_api.access',return_value='organization_admin'):
            with self.assertRaises(HTTPException) as error:restrict_application(ORG,ID,ApplicationPermissions(subject='dev',permissions=['read']),user='admin',conn=conn)
            self.assertEqual(error.exception.status_code,404)

    def test_otlp_payload_has_no_request_or_exception_content(self):
        body=otlp_span('evaluation',10,20,'a'*32)
        span=body['resourceSpans'][0]['scopeSpans'][0]['spans'][0]
        self.assertEqual(span['traceId'],'a'*32)
        self.assertEqual(span['startTimeUnixNano'],'10')
        self.assertEqual(set(span),{'traceId','spanId','name','kind','startTimeUnixNano','endTimeUnixNano'})


import os


@unittest.skipUnless(os.environ.get('APPSEC_TEST_DATABASE_URL'), 'disposable PostgreSQL required')
class AdministrationDatabaseTests(unittest.TestCase):
    def test_upgrade_invitation_and_immutable_audit(self):
        import uuid

        from psycopg.errors import RaiseException

        from appsec.audit import record
        from appsec.history import connect
        from appsec.migrations import upgrade, verify

        with connect(os.environ['APPSEC_TEST_DATABASE_URL']) as conn:
            upgrade(conn); upgrade(conn); verify(conn)
            org = str(uuid.uuid4())
            conn.execute('INSERT INTO organizations VALUES (%s,%s)', (org, 'synthetic-admin-test'))
            conn.execute("INSERT INTO memberships VALUES (%s,'inviter','organization_admin')", (org,))
            created = invite(org, InvitationInput(subject='invited',role='developer',expires_at='2099-01-01T00:00:00Z'),user='inviter',conn=conn)
            self.assertEqual(accept(created.id,user='invited',conn=conn).status,'accepted')
            self.assertEqual(accept(created.id,user='invited',conn=conn).status,'accepted')
            self.assertEqual(conn.execute("SELECT count(*) FROM memberships WHERE org_id=%s AND subject='invited'", (org,)).fetchone()[0],1)
            record(conn,org,'inviter','membership.changed','invited',previous_ref='auditor',new_ref='developer')
            with self.assertRaises(RaiseException), conn.transaction():
                conn.execute('DELETE FROM audit_events WHERE org_id=%s',(org,))
            conn.rollback()
