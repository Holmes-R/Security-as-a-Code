import copy
import json
import os
import unittest
from pathlib import Path

from appsec.adapters import django_source, semgrep_report
from appsec.core import InputError, read_evidence, target
from appsec.milestone2 import decisions, make_run, replay, resolve

T = target('example/repository','a'*40)
AT = '2026-12-04T00:00:00Z'
EXPIRES = '2026-12-05T00:00:00Z'


def requirement(params):
    return {'mandatory':True,'scope':'committed-tree','parameters':params}


def baseline():
    return {'version':2,'application':'org','controls':{
        'secrets.no_findings':requirement({}),
        'semgrep.severity_threshold':requirement({'threshold':'error'}),
        'django.hsts':requirement({'min_seconds':3600,'settings_path':'settings.py'})}}


def approvals():
    return {'version':1,'exceptions':[{'id':'EX-1','repository':T['repository'],'control':'semgrep.severity_threshold','scope':'committed-tree','owner':'team','approver':'security','reason':'temporary remediation','expires_at':EXPIRES}]}


def observations():
    return {'secrets.no_findings':read_evidence(Path(__file__).parents[1]/'fixtures/clean.json'),
            'semgrep.severity_threshold':semgrep_report({'results':[{'extra':{'severity':'ERROR'},'lines':'DO_NOT_EXPORT'}],'errors':[]},T,'1.100','rules-sha',0),
            'django.hsts':django_source('SECURE_HSTS_SECONDS = 7200','settings.py',T)}


def run():
    return make_run('historical',resolve(baseline(),{'version':2,'application':'a','controls':{}}),T,observations(),approvals(),AT)


class Milestone2Tests(unittest.TestCase):
    def test_resolution(self):
        b=baseline(); r=copy.deepcopy(b); r['controls']['semgrep.severity_threshold']['parameters']['threshold']='warning'
        self.assertEqual(resolve(b,r)['sources']['semgrep.severity_threshold']['threshold'],'repository')
        r['controls']['django.hsts']['parameters']['min_seconds']=0
        with self.assertRaisesRegex(InputError,'weakening'): resolve(b,r)
        r=copy.deepcopy(b);r['controls']['secrets.no_findings']['mandatory']=False
        with self.assertRaisesRegex(InputError,'weakening'): resolve(b,r)

    def test_exception_boundary_and_historical_replay(self):
        old=run();self.assertEqual(old['decision']['gate'],'allow')
        finding=next(r for r in old['decision']['results'] if r['control_id']=='semgrep.severity_threshold')
        self.assertEqual(finding['decision'],'fail');self.assertTrue(finding['exception_changed_gate'])
        expired=decisions(old['effective'],T,old['evidence'],approvals(),EXPIRES)
        self.assertEqual(expired['gate'],'block')
        changed=baseline();changed['controls']['django.hsts']['parameters']['min_seconds']=99999
        self.assertEqual(replay(json.loads(json.dumps(old,sort_keys=True))),old['decision'])
        changed_run=make_run('new',resolve(changed,{'version':2,'application':'a','controls':{}}),T,observations(),approvals(),EXPIRES)
        self.assertEqual(changed_run['decision']['gate'],'block')

    def test_partial_unknown_and_dynamic(self):
        for raw in [{'results':[],'errors':[{'message':'secret'}]}, {'results':[{'extra':{'severity':'CRITICAL'}}],'errors':[]}, {'results':[],'errors':[],'paths':{'skipped':['x']}}]:
            e=semgrep_report(raw,T,'1','r',0);self.assertEqual(e['status'],'incomplete')
        for source in ['SECURE_HSTS_SECONDS = int(env("HSTS"))','from .base import *\nSECURE_HSTS_SECONDS=7200','SECURE_HSTS_SECONDS=7200\nexec("x")']:
            self.assertEqual(django_source(source,'settings.py',T)['status'],'incomplete')
        for source in ['SECURE_HSTS_SECONDS: int = 7200','SECURE_HSTS_SECONDS=0\nSECURE_HSTS_SECONDS=7200']:
            self.assertEqual(django_source(source,'settings.py',T)['data']['seconds'],7200)

    def test_v1_fixture_and_sanitization(self):
        r=run();self.assertEqual(r['evidence']['secrets.no_findings']['version'],1)
        self.assertEqual(next(x for x in r['decision']['results'] if x['control_id']=='secrets.no_findings')['decision'],'pass')
        self.assertNotIn('DO_NOT_EXPORT',str(r))
        r['bundle_version']='different'
        with self.assertRaises(InputError):replay(r)


@unittest.skipUnless(os.environ.get('APPSEC_TEST_DATABASE_URL'),'disposable PostgreSQL URL required')
class PostgresTests(unittest.TestCase):
    def test_migration_ingestion_immutability(self):
        from appsec.history import connect, ingest, migrate
        with connect(os.environ['APPSEC_TEST_DATABASE_URL']) as conn:
            migrate(conn);migrate(conn)
            original=run();ingest(conn,original);ingest(conn,original)
            stored=conn.execute('SELECT body FROM appsec_runs WHERE id=%s',('historical',)).fetchone()[0]
            self.assertEqual(replay(stored),original['decision'])
            conflict=copy.deepcopy(original);conflict['run_id']='historical';conflict['effective']['sources']={}
            with self.assertRaises(InputError):ingest(conn,conflict)
            conn.commit()
            from psycopg.errors import RaiseException
            with self.assertRaises(RaiseException), conn.transaction():conn.execute("DELETE FROM appsec_runs WHERE id='historical'")
