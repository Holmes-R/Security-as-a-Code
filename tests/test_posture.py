import copy
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock

from appsec.core import InputError
from appsec.git_provider import LocalGit
from appsec import posture as p

AT='2026-12-04T00:00:00Z'
LATER='2026-12-04T01:00:00Z'
NEXT='2026-12-04T02:00:00Z'
SOURCE='# settings header\nDEBUG = False\nSECURE_HSTS_SECONDS: int = 7200  # reviewed HSTS\nALLOWED_HOSTS = ["example.test"]\n'


def policy(minimum=7200):
    return {'version':2,'application':'web','controls':{'django.hsts':{'mandatory':True,'scope':'committed-tree','parameters':{'min_seconds':minimum,'settings_path':'settings.py'}}}}


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        def git(*args):return subprocess.check_output(['git','-C',str(self.root),*args],stderr=subprocess.DEVNULL)
        git('init','-b','main');git('config','user.name','Local');git('config','user.email','local@example.invalid')
        (self.root/'settings.py').write_text(SOURCE);git('add','.');git('commit','-m','passing baseline')
        self.provider=LocalGit(self.root)
        self.state=p.initial('application-a','staging','example/web',policy())

    def change(self,source):
        base=self.provider.head();new=self.provider.commit_file(base,'settings.py',source,'operator configuration change')
        self.provider.git('update-ref','refs/heads/main',new,base);return new

    def regression(self):
        p.tick(self.state,self.provider,AT)
        self.change(SOURCE.replace('7200','0'))
        p.tick(self.state,self.provider,LATER)
        return self.state['findings'][-1]['id']

    def proposal(self):
        fid=self.regression();return p.plan(self.state,self.provider,fid,'manager',LATER)

    def approved(self):
        plan=self.proposal();p.approve(self.state,plan['digest'],'approver',True,LATER,plan['digest']);return plan

    def publish(self,plan):
        return p.publish(self.state,self.provider,plan['digest'],LATER,lambda actor,kind:None)

    def test_complete_local_git_lifecycle(self):
        plan=self.approved();self.assertIn('-SECURE_HSTS_SECONDS: int = 0',plan['content']['diff'])
        self.assertNotIn('DEBUG',plan['content']['diff'])
        self.publish(plan);self.assertEqual(plan['status'],'pr_open')
        self.assertEqual(self.state['findings'][0]['status'],'open')
        self.publish(plan);self.assertEqual(len(list(self.provider.meta.glob('*.json'))),1)
        merged=self.provider.merge(plan['pr'])
        self.assertEqual(self.state['findings'][0]['status'],'open')
        self.assertTrue(p.verify(self.state,self.provider,plan['digest'],'merge-event',NEXT))
        self.assertEqual(self.state['findings'][0]['status'],'closed')
        self.assertEqual(plan['verification']['revision'],merged)
        self.assertEqual(self.provider.read(merged,'settings.py'),SOURCE)
        count=len(self.state['timeline'])
        self.assertTrue(p.verify(self.state,self.provider,plan['digest'],'merge-event',NEXT))
        self.assertEqual(len(self.state['timeline']),count)
        self.assertEqual(p.classify(*self.state['runs'][:2])['kind'],'observed_configuration_change')
        # State is durable JSON, not an in-memory-only object contract.
        self.assertEqual(json.loads(json.dumps(self.state)),self.state)

    def test_outage_retry_and_no_duplicate_findings(self):
        p.tick(self.state,self.provider,AT)
        provider=Mock(wraps=self.provider);provider.read.side_effect=OSError('DO_NOT_LOG_RAW_SOURCE')
        p.tick(self.state,provider,LATER)
        self.assertEqual(self.state['runs'][-1]['decision'],'unknown')
        self.assertEqual(self.state['timeline'][-1]['drift']['kind'],'evidence_collection_failure')
        self.assertFalse(p.tick(self.state,provider,LATER))
        p.tick(self.state,provider,'2026-12-04T01:00:11Z')
        self.assertEqual(len(self.state['findings']),1)
        self.assertNotIn('DO_NOT_LOG',str(self.state))
        self.assertEqual(self.state['attempt'],2)

    def test_policy_only_and_uncertainty(self):
        self.state['policy']=policy(3600);p.tick(self.state,self.provider,AT)
        self.state['policy']=policy(14400);p.tick(self.state,self.provider,LATER)
        self.assertEqual(self.state['timeline'][-1]['drift']['kind'],'policy_change')
        self.state['policy']=policy(18000);self.change(SOURCE.replace('7200','100'))
        p.tick(self.state,self.provider,NEXT)
        self.assertEqual(self.state['timeline'][-1]['drift']['kind'],'uncertain_multiple_inputs')
        incompatible=copy.deepcopy(self.state['runs'][-1]);incompatible['environment']='production'
        self.assertEqual(p.classify(self.state['runs'][0],incompatible)['kind'],'incompatible')

    def test_stale_base_policy_digest_and_revoked_approver(self):
        plan=self.approved();self.change(SOURCE.replace('7200','0')+'OTHER=True\n')
        self.publish(plan);self.assertEqual(plan['status'],'stale')
        new=p.plan(self.state,self.provider,self.state['findings'][0]['id'],'manager',NEXT)
        self.assertEqual(plan['status'],'superseded')
        self.assertNotEqual(new['digest'],plan['digest'])
        p.approve(self.state,new['digest'],'approver',True,NEXT,new['digest'])
        def denied(*args):raise PermissionError('membership removed')
        with self.assertRaises(PermissionError):p.publish(self.state,self.provider,new['digest'],NEXT,denied)
        new['content']['diff']+='tampered'
        self.publish(new);self.assertEqual(new['status'],'stale')
        self.assertFalse(list(self.provider.meta.glob('*.json')))

    def test_declined_approval_and_manual_dynamic(self):
        plan=self.proposal()
        with self.assertRaises(InputError):p.approve(self.state,plan['digest'],'manager',True,LATER,plan['digest'])
        p.approve(self.state,plan['digest'],'approver',False,LATER,plan['digest'])
        self.assertEqual(plan['status'],'declined')
        with self.assertRaises(InputError):self.publish(plan)
        self.change('SECURE_HSTS_SECONDS = int(env("HSTS"))\n')
        result=p.plan(self.state,self.provider,self.state['findings'][0]['id'],'manager',NEXT)
        self.assertEqual(result['status'],'manual')
        self.assertFalse(list(self.provider.meta.glob('*.json')))

    def test_merged_change_fails_or_unknown_never_closes(self):
        plan=self.approved();self.publish(plan)
        bad=self.provider.commit_file(plan['content']['base_commit'],'settings.py',SOURCE.replace('7200','1'))
        self.provider.merge(plan['pr'],override=bad)
        self.assertFalse(p.verify(self.state,self.provider,plan['digest'],'bad-merge',NEXT))
        self.assertEqual(plan['status'],'verification_failed')
        self.assertEqual(self.state['findings'][0]['status'],'open')
        unavailable=Mock(wraps=self.provider);unavailable.read.side_effect=OSError('outage')
        self.assertFalse(p.verify(self.state,unavailable,plan['digest'],'retry-verification','2026-12-04T02:00:11Z'))
        self.assertEqual(plan['verification']['decision'],'unknown')
        self.assertEqual(self.state['findings'][0]['status'],'open')

    def test_event_conflict_and_repeated_setting(self):
        fid=self.regression();obs=self.state['runs'][-1]
        event=next(reversed(self.state['events']))
        count=len(self.state['runs']);p.record(self.state,event,obs,LATER)
        self.assertEqual(len(self.state['runs']),count)
        altered=copy.deepcopy(obs);altered['revision']='b'*40
        with self.assertRaises(InputError):p.record(self.state,event,altered,LATER)
        self.change('SECURE_HSTS_SECONDS=1\nSECURE_HSTS_SECONDS=2\n')
        self.assertEqual(p.plan(self.state,self.provider,fid,'manager',NEXT)['status'],'manual')

    def test_failed_provider_retry_reconciles_one_pr(self):
        plan=self.approved();provider=Mock(wraps=self.provider)
        def crashed(p1,updated):
            self.provider.open_pr(p1,updated)
            raise OSError('lost response after external write')
        provider.open_pr.side_effect=crashed
        p.publish(self.state,provider,plan['digest'],LATER,lambda *args:None)
        self.assertEqual(plan['status'],'failed')
        self.publish(plan);self.assertEqual(plan['status'],'pr_open')
        self.assertEqual(len(list(self.provider.meta.glob('*.json'))),1)


class GitHubContractTests(unittest.TestCase):
    def test_reconciles_existing_pr_without_write(self):
        from appsec.git_provider import GitHub
        provider=GitHub('example/web','UNUSED_TOKEN')
        provider.request=Mock(return_value=[{'number':7,'html_url':'https://github.com/example/web/pull/7','head':{'sha':'a'*40}}])
        provider.check_change=Mock()
        plan={'digest':'b'*64,'content':{}}
        pr=provider.open_pr(plan,'not used')
        self.assertEqual(pr['id'],7)
        self.assertEqual(provider.request.call_count,1)
        self.assertEqual(provider.request.call_args.args[0],'GET')

    def test_actual_merged_revision_not_head(self):
        from appsec.git_provider import GitHub
        provider=GitHub('example/web','UNUSED_TOKEN')
        provider.request=Mock(return_value={'merged':True,'merge_commit_sha':'b'*40,'head':{'sha':'c'*40}})
        self.assertEqual(provider.merged({'id':7}),'b'*40)
        provider.request.return_value={'merged':False,'merge_commit_sha':'b'*40}
        self.assertIsNone(provider.merged({'id':7}))

    def test_symlink_is_not_read_as_regular_file(self):
        from appsec.git_provider import GitHub
        provider=GitHub('example/web','UNUSED_TOKEN')
        provider.request=Mock(side_effect=[{'tree':{'sha':'a'*40}},{'tree':[{'path':'settings.py','mode':'120000','sha':'b'*40}]}])
        with self.assertRaises(InputError):provider.read('a'*40,'settings.py')


class AdditionalSafetyTests(unittest.TestCase):
    setUp=WorkflowTests.setUp
    change=WorkflowTests.change
    regression=WorkflowTests.regression
    proposal=WorkflowTests.proposal
    approved=WorkflowTests.approved
    publish=WorkflowTests.publish
    def test_policy_change_stales_publication_and_verification(self):
        plan=self.approved();self.state['policy']=policy(14400)
        self.publish(plan);self.assertEqual(plan['status'],'stale')
        self.assertFalse(list(self.provider.meta.glob('*.json')))

    def test_post_merge_policy_change_keeps_finding_open(self):
        plan=self.approved();self.publish(plan);self.provider.merge(plan['pr'])
        self.state['policy']=policy(14400)
        self.assertFalse(p.verify(self.state,self.provider,plan['digest'],'merged',NEXT))
        self.assertEqual(plan['status'],'stale')
        self.assertEqual(plan['verification']['decision'],'pass')
        self.assertEqual(self.state['findings'][0]['status'],'open')

    def test_loss_of_static_evidence_and_bounded_retries(self):
        p.tick(self.state,self.provider,AT)
        self.change('SECURE_HSTS_SECONDS = env("HSTS")\n')
        p.tick(self.state,self.provider,LATER)
        self.assertEqual(self.state['timeline'][-1]['drift']['kind'],'loss_of_evidence')
        p.tick(self.state,self.provider,'2026-12-04T01:00:11Z')
        p.tick(self.state,self.provider,'2026-12-04T01:00:32Z')
        self.assertFalse(p.tick(self.state,self.provider,'2026-12-04T01:01:00Z'))
        self.assertEqual(self.state['attempt'],3)
