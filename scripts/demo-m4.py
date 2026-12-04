"""Entire remediation lifecycle against a newly created disposable real Git repository."""
import json
import subprocess
import tempfile
from pathlib import Path

from appsec import posture as p
from appsec.git_provider import LocalGit

source='# HSTS demonstration\nDEBUG = False\nSECURE_HSTS_SECONDS = 7200  # retain this comment\n'
policy={'version':2,'application':'demo','controls':{'django.hsts':{'mandatory':True,'scope':'committed-tree','parameters':{'settings_path':'settings.py','min_seconds':7200}}}}
with tempfile.TemporaryDirectory(prefix='appsec-m4-') as tmp:
    root=Path(tmp)
    def git(*args):subprocess.run(['git','-C',tmp,*args],check=True,capture_output=True)
    git('init','-b','main');git('config','user.name','Demo');git('config','user.email','demo@example.invalid')
    (root/'settings.py').write_text(source);git('add','.');git('commit','-m','passing baseline')
    provider=LocalGit(root)
    state=p.initial('demo-application','staging','local/demo',policy)
    p.tick(state,provider,'2026-12-04T00:00:00Z')
    print('1. Baseline:',state['runs'][-1]['decision'])
    base=provider.head();regression=provider.commit_file(base,'settings.py',source.replace('7200','0'),'operator introduces regression')
    provider.git('update-ref','refs/heads/main',regression,base)
    p.tick(state,provider,'2026-12-04T01:00:00Z')
    finding=state['findings'][-1]
    print('2. Regression:',state['runs'][-1]['decision'],finding['drift']['kind'])
    plan=p.plan(state,provider,finding['id'],'manager','2026-12-04T01:01:00Z')
    print('3. Proposed diff:\n'+plan['content']['diff'])
    p.approve(state,plan['digest'],'security-approver',True,'2026-12-04T01:02:00Z',plan['digest'])
    p.publish(state,provider,plan['digest'],'2026-12-04T01:03:00Z',lambda actor,permission:None)
    print('4. Approved exact digest and opened one local PR:',plan['status'])
    assert finding['status']=='open'
    provider.merge(plan['pr'])
    print('5. Merge alone leaves finding:',finding['status'])
    assert p.verify(state,provider,plan['digest'],'merged-event','2026-12-04T01:04:00Z')
    print('6. Matching merged-revision verification:',plan['verification']['decision'],'finding:',finding['status'])
    Path('runs/m4').mkdir(parents=True,exist_ok=True)
    Path('runs/m4/demo.json').write_text(json.dumps(state,indent=2)+'\n')
    print('Timeline and exact plan saved: runs/m4/demo.json')
