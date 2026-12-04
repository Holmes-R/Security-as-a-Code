"""Generate reproducible synthetic observations; no real scanner claim."""
import json
from pathlib import Path

from appsec.adapters import django_source, semgrep_report
from appsec.core import read_evidence, target

root=Path('examples/m2');root.mkdir(parents=True,exist_ok=True)
def write(name,value): (root/name).write_text(json.dumps(value,indent=2)+'\n')
def req(p): return {'mandatory':True,'scope':'committed-tree','parameters':p}
b={'version':2,'application':'organization','controls':{'secrets.no_findings':req({}),'semgrep.severity_threshold':req({'threshold':'error'}),'django.hsts':req({'settings_path':'settings.py','min_seconds':3600})}}
write('baseline.json',b)
for name,threshold,seconds in [('a','warning',7200),('b','info',14400)]:
 repo=root/('repo-'+name);repo.mkdir(exist_ok=True)
 (repo/'settings.py').write_text('SECURE_HSTS_SECONDS = '+str(seconds)+'\n')
 write('repo-'+name+'.json',{'version':2,'application':name,'controls':{'semgrep.severity_threshold':req({'threshold':threshold}),'django.hsts':req({'settings_path':'settings.py','min_seconds':seconds})}})
 t=target('example/'+name,'a'*40)
 e=read_evidence('fixtures/clean.json');e['repository']=t['repository']
 write('evidence-'+name+'.json',{'secrets.no_findings':e,'semgrep.severity_threshold':semgrep_report({'results':[{'extra':{'severity':'ERROR'}}],'errors':[]},t,'demo','synthetic-rules',0),'django.hsts':django_source((repo/'settings.py').read_text(),'settings.py',t)})
write('approvals.json',{'version':1,'exceptions':[{'id':'EX-'+n,'repository':'example/'+n,'control':'semgrep.severity_threshold','scope':'committed-tree','owner':'team-'+n,'approver':'organization-security','reason':'synthetic demonstration','expires_at':'2026-12-05T00:00:00Z'} for n in ['a','b']]})
