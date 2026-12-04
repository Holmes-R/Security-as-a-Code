"""Advanced policy contracts; historical evaluator fixtures remain valid."""

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import yaml
from fastapi import HTTPException

from appsec import policy_management as pm
from appsec import policy_service as service
from appsec.core import canonical, digest, target
from appsec.policy_cli import pull
from appsec.policy_editor import patch_source

CONTEXT={'applications':'example','environments':'production','business_units':'platform','teams':'web'}


def document(level='organization',seconds=3600):
    doc=pm.templates()[0]['policy']
    doc['id']=level+'-policy';doc['level']=level
    doc['controls'].pop('secrets.no_findings')
    doc['controls']['django.hsts']['parameters']['min_seconds']=seconds
    return doc


def run():
    from appsec.adapters import django_source
    from appsec.milestone2 import make_run
    doc=document()
    resolved=pm.effective([doc],CONTEXT)
    t=target('example/repo','a'*40)
    e=django_source('SECURE_HSTS_SECONDS = 3600\n','settings.py',t)
    return make_run('old-run',resolved['effective'],t,{'django.hsts':e},{'version':1,'exceptions':[]},'2026-12-04T00:00:00Z')


class PolicyManagementTests(unittest.TestCase):
    def test_schema_and_old_policy_migration(self):
        old=yaml.safe_load(Path('appsec.yaml').read_text())
        converted=pm.migrate(old)
        self.assertEqual(converted['version'],3)
        self.assertEqual(old['version'],1)
        self.assertEqual(pm.SCHEMA['$schema'],'https://json-schema.org/draft/2020-12/schema')
        with self.assertRaises(pm.PolicyError):pm.migrate(dict(old,version=True))
        from appsec.milestone2 import observation
        e=json.loads(Path('fixtures/clean.json').read_text())
        self.assertEqual(observation('secrets.no_findings',target(e['repository'],e['commit']),e),e)

    def test_hierarchy_deterministic_origins(self):
        chain=[document(level,3600+i*1000) for i,level in enumerate(pm.LEVELS)]
        forward=pm.effective(chain,CONTEXT)
        self.assertEqual(forward,pm.effective(list(reversed(chain)),CONTEXT))
        self.assertEqual(forward['origins']['django.hsts']['min_seconds']['level'],'environment')
        self.assertEqual(forward['origins']['django.hsts']['mandatory']['level'],'organization')
        self.assertEqual(forward['effective']['policy']['controls']['django.hsts']['parameters']['min_seconds'],7600)

    def test_weakening_conflicts_selectors_and_evidence(self):
        base=document();child=document('team',0)
        with self.assertRaisesRegex(pm.PolicyError,'weakens'):pm.effective([base,child],CONTEXT)
        child=document('team',7200);child['controls']['django.hsts']['mandatory']=False
        with self.assertRaises(pm.PolicyError):pm.effective([base,child],CONTEXT)
        child=document('team',7200)
        base['controls']['django.hsts']['evidence']['scanner_versions']=['1']
        with self.assertRaisesRegex(pm.PolicyError,'broadens'):pm.effective([base,child],CONTEXT)
        base=document();child['selectors']['environments']=['development']
        self.assertEqual(len(pm.effective([base,child],CONTEXT)['policies']),1)
        with self.assertRaisesRegex(pm.PolicyError,'organization'):pm.effective([child],CONTEXT)

    def test_publication_overlap(self):
        with self.assertRaisesRegex(pm.PolicyError,'same level'):pm.publication_conflicts([document()],dict(document(),id='other'))
        with self.assertRaises(pm.PolicyError):pm.publication_conflicts([document()],document('application',0))
        pm.publication_conflicts([document()],document('application',7200))

    def test_duplicate_yaml_errors_and_visual_synchronization(self):
        source='# retain comment\n'+yaml.safe_dump(document(),sort_keys=False)
        source=source.replace('min_seconds: 3600','min_seconds: 3600 # setting explanation')
        result=patch_source(source,['controls','django.hsts','parameters','min_seconds'],7200)
        self.assertIn('# retain comment',result['source'])
        self.assertIn('min_seconds: 7200 # setting explanation',result['source'])
        self.assertEqual(pm.parse(result['source']),result['policy'])
        with self.assertRaises(pm.PolicyError) as caught:pm.parse(source+'version: 3\n')
        self.assertGreater(caught.exception.diagnostic['line'],1)
        bad=source.replace('min_seconds: 3600','min_seconds: true')
        with self.assertRaises(pm.PolicyError) as caught:pm.parse(bad)
        self.assertGreater(caught.exception.diagnostic['line'],1)

    def test_simulation_never_mutates_history(self):
        original=run();before=canonical(original)
        proposed=pm.effective([document(),document('application',7200)],CONTEXT)
        result=pm.simulate(proposed,original,'2026-12-05T00:00:00Z')
        self.assertEqual(result['newly_failing'],['django.hsts'])
        self.assertTrue(result['gate_changed'])
        self.assertEqual(canonical(original),before)
        proposed['evidence_requirements']['django.hsts']['scanner_versions']=['unsupported']
        self.assertEqual(pm.simulate(proposed,original,'2026-12-05T00:00:00Z')['unknown'],['django.hsts'])

    def test_exception_reference_requires_trusted_active_approval(self):
        doc=document(seconds=7200);doc['exception_refs']=['EX-1']
        resolved=pm.effective([doc],CONTEXT);original=run()
        approval={'version':1,'exceptions':[{'id':'EX-1','repository':'example/repo','control':'django.hsts','scope':'committed-tree','owner':'owner','approver':'reviewer','reason':'temporary','expires_at':'2026-12-06T00:00:00Z'}]}
        result=pm.simulate(resolved,original,'2026-12-05T00:00:00Z',approval)
        self.assertEqual(result['proposed']['gate'],'allow')
        self.assertEqual(result['proposed']['results'][0]['decision'],'fail')
        self.assertEqual(pm.simulate(resolved,original,'2026-12-06T00:00:00Z',approval)['proposed']['gate'],'block')
        self.assertEqual(pm.simulate(resolved,original,'2026-12-05T00:00:00Z')['proposed']['gate'],'block')

    def test_bundle_integrity_offline_and_old_pin(self):
        body=pm.bundle([document()],CONTEXT);pin=digest(canonical(body))
        with tempfile.TemporaryDirectory() as root:
            source=Path(root)/'export.json';source.write_bytes(canonical(body));cache=Path(root)/'cache'
            self.assertEqual(pull(str(source),pin,cache),body)
            source.unlink()
            with patch('urllib.request.build_opener',side_effect=AssertionError('network disabled')):
                self.assertEqual(pull('https://unreachable',pin,cache,True),body)
            current=document(seconds=9999)
            self.assertNotEqual(pm.bundle([current],CONTEXT),body)
            self.assertEqual(pm.verify_bundle(body,pin),body)
            changed=copy.deepcopy(body);changed['compiler']='unsupported'
            with self.assertRaises(pm.PolicyError):pm.verify_bundle(changed,digest(canonical(changed)))
            with self.assertRaises(pm.PolicyError):pm.verify_bundle(changed,pin)

    def test_cli_commands_offline(self):
        with tempfile.TemporaryDirectory() as root:
            policy=Path(root)/'policy.yaml';policy.write_text(yaml.safe_dump(document()))
            output=subprocess.run([sys.executable,'-m','appsec.cli','policy','resolve','--policy',str(policy),'--application','example','--environment','production'],capture_output=True,check=False)
            self.assertEqual(output.returncode,0,output.stderr)
            self.assertEqual(json.loads(output.stdout)['version'],1)

    def test_catalog_templates_and_unsupported_control(self):
        catalog=pm.registry()
        self.assertEqual({c['lifecycle'] for c in catalog},{'supported','partial','unavailable'})
        self.assertEqual(len(pm.templates()),7)
        for template in pm.templates():pm.validate(template['policy'])
        doc=document();doc['controls']['http.hsts_deployed']=copy.deepcopy(doc['controls']['django.hsts'])
        with self.assertRaises(pm.PolicyError):pm.validate(doc)

    def test_pin_evaluation_exit_and_incompatible_cache_history(self):
        with tempfile.TemporaryDirectory() as root:
            root=Path(root);body=pm.bundle([document(seconds=7200)],CONTEXT);pin=digest(canonical(body))
            source=root/'bundle.json';source.write_bytes(canonical(body))
            saved=root/'run.json';saved.write_bytes(canonical(run()))
            args=[sys.executable,'-m','appsec.cli','policy','evaluate','--bundle',str(source),'--pin',pin,'--run',str(saved),'--at','2026-12-05T00:00:00Z','--application','example','--environment','production','--business-unit','platform','--team','web']
            result=subprocess.run(args,capture_output=True,check=False)
            self.assertEqual(result.returncode,1,result.stderr)
            self.assertEqual(json.loads(result.stdout)['decision']['gate'],'block')
            body['compiler']='older-compiler';pin=digest(canonical(body))
            cache=root/'cache';cache.mkdir();(cache/(pin+'.json')).write_bytes(canonical(body))
            result=subprocess.run([sys.executable,'-m','appsec.cli','policy','history','--cache',str(cache)],capture_output=True,check=False)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertFalse(json.loads(result.stdout)[0]['compatible'])

    def test_invalid_yaml_semantics_and_schema_response_models(self):
        doc=document();doc['controls']['django.hsts']['parameters']['settings_path']='../settings.py'
        with self.assertRaises(pm.PolicyError) as error:pm.parse(yaml.safe_dump(doc))
        self.assertGreater(error.exception.diagnostic['line'],1)
        with self.assertRaises(pm.PolicyError):pm.parse('x: &x [1]\ny: *x')
        from appsec.hosted import app
        schema=app.openapi()
        self.assertIn('/api/v1/orgs/{org}/policy-workspace/versions',schema['paths'])
        self.assertFalse(schema['components']['schemas']['Change']['additionalProperties'])

    def test_self_review_and_stale_edits(self):
        conn=MagicMock();row={'body':document(),'author':'author','state':'pending_review','edit_version':2,'reviewer':None,'reviewed_digest':None}
        with patch.object(service,'authorize'),patch.object(service,'load',return_value=row):
            with self.assertRaises(HTTPException) as caught:service.transition(conn,'org','id','author','approve',2)
            self.assertEqual(caught.exception.status_code,403)
            with self.assertRaises(HTTPException) as caught:service.transition(conn,'org','id','reviewer','approve',1)
            self.assertEqual(caught.exception.status_code,409)
        conn.execute.assert_not_called()

    def test_revoked_reviewer_cannot_publish(self):
        row={'body':document(),'author':'author','state':'approved','edit_version':3,'reviewer':'reviewer','reviewed_digest':digest(canonical(document()))}
        with patch.object(service,'load',return_value=row),patch.object(service,'authorize',side_effect=[None,HTTPException(403)]),self.assertRaises(HTTPException):
            service.transition(MagicMock(),'org','id','publisher','publish',3)


@unittest.skipUnless(os.environ.get('APPSEC_TEST_DATABASE_URL'),'disposable PostgreSQL required')
class PolicyDatabaseTests(unittest.TestCase):
    def test_review_publish_rollback_and_tenant_boundary(self):
        import uuid

        from appsec.history import connect
        from appsec.migrations import upgrade, verify
        with connect(os.environ['APPSEC_TEST_DATABASE_URL']) as conn:
            upgrade(conn);verify(conn)
            org=str(uuid.uuid4())
            conn.execute('INSERT INTO organizations VALUES (%s,%s)',(org,'policy-test'))
            for user,role in [('author','developer'),('reviewer','approver'),('publisher','manager')]:
                conn.execute('INSERT INTO memberships VALUES (%s,%s,%s)',(org,user,role))
            identity=service.create(conn,org,'author',yaml.safe_dump(document()))
            service.transition(conn,org,identity,'author','request_review',1)
            service.transition(conn,org,identity,'reviewer','approve',2,'reviewed synthetic policy')
            service.transition(conn,org,identity,'publisher','publish',3)
            self.assertEqual(service.load(conn,org,identity)['state'],'published')
            with self.assertRaises(HTTPException):service.load(conn,str(uuid.uuid4()),identity)
            original=service.load(conn,org,identity)['source']
            rollback=service.create(conn,org,'author',original)
            self.assertEqual(service.load(conn,org,rollback)['body']['revision'],2)
            self.assertEqual(service.load(conn,org,identity)['body']['revision'],1)
            conn.rollback()

    def test_duplicate_concurrent_publication(self):
        import uuid
        from concurrent.futures import ThreadPoolExecutor

        from appsec.history import connect
        from appsec.migrations import upgrade

        dsn=os.environ['APPSEC_TEST_DATABASE_URL']
        with connect(dsn) as conn:
            upgrade(conn)
            org=str(uuid.uuid4())
            conn.execute('INSERT INTO organizations VALUES (%s,%s)',(org,'concurrent-policy'))
            for user,role in [('writer','developer'),('checker','approver'),('publisher','manager')]:
                conn.execute('INSERT INTO memberships VALUES (%s,%s,%s)',(org,user,role))
            identity=service.create(conn,org,'writer',yaml.safe_dump(document()))
            service.transition(conn,org,identity,'writer','request_review',1)
            service.transition(conn,org,identity,'checker','approve',2)
        def publish_once(_):
            try:
                with connect(dsn) as conn:
                    service.transition(conn,org,identity,'publisher','publish',3)
                return 200
            except HTTPException as error:
                return error.status_code
        with ThreadPoolExecutor(max_workers=2) as workers:
            self.assertEqual(sorted(workers.map(publish_once,range(2))),[200,409])
        with connect(dsn) as conn:
            self.assertEqual(conn.execute('SELECT count(*) FROM policy_publications WHERE id=%s',(identity,)).fetchone()[0],1)

    def test_scheduled_publication_and_immutable_source(self):
        import uuid
        from datetime import UTC, datetime, timedelta

        from psycopg.errors import RaiseException

        from appsec.history import connect
        from appsec.migrations import upgrade
        with connect(os.environ['APPSEC_TEST_DATABASE_URL']) as conn:
            upgrade(conn)
            org=str(uuid.uuid4())
            conn.execute('INSERT INTO organizations VALUES (%s,%s)',(org,'scheduled-policy'))
            for user,role in [('writer','developer'),('checker','approver'),('publisher','manager')]:
                conn.execute('INSERT INTO memberships VALUES (%s,%s,%s)',(org,user,role))
            identity=service.create(conn,org,'writer',yaml.safe_dump(document()))
            service.transition(conn,org,identity,'writer','request_review',1)
            service.transition(conn,org,identity,'checker','approve',2)
            service.transition(conn,org,identity,'publisher','publish',3,at=datetime.now(UTC)+timedelta(hours=1))
            self.assertEqual(service.load(conn,org,identity)['state'],'approved')
            conn.execute("UPDATE policy_drafts SET publication_at=now()-interval '1 second' WHERE id=%s",(identity,))
            service.publish_due(conn)
            self.assertEqual(service.load(conn,org,identity)['state'],'published')
            with self.assertRaises(RaiseException),conn.transaction():
                conn.execute("UPDATE policy_drafts SET source='tampered' WHERE id=%s",(identity,))
            conn.rollback()
