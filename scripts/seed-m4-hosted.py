"""Explicit disposable Compose setup: a real local Git repository and authorized tenant schedule."""
from datetime import datetime,timezone,timedelta
import json
import os
from pathlib import Path
import subprocess
import uuid
from psycopg.types.json import Jsonb
from appsec.history import connect
from appsec.hosted import hosted_migrate
from appsec.git_provider import LocalGit
from appsec import posture as p
from appsec.posture_store import save

root=Path('/repos/demo');root.mkdir(parents=True,exist_ok=True)
if (root/'.git').exists():raise SystemExit('Demo repository already exists; refusing to overwrite it')
def git(*args):subprocess.run(['git','-C',str(root),*args],check=True,capture_output=True)
git('init','-b','main');git('config','user.name','Local demo');git('config','user.email','demo@example.invalid')
source='# Local posture demo\nDEBUG = False\nSECURE_HSTS_SECONDS = 7200  # retain comment\n'
(root/'settings.py').write_text(source);git('add','.');git('commit','-m','passing baseline')
policy={'version':2,'application':'demo-m4','controls':{'django.hsts':{'mandatory':True,'scope':'committed-tree','parameters':{'settings_path':'settings.py','min_seconds':7200}}}}
org='20000000-0000-0000-0000-000000000001';admin='10000000-0000-0000-0000-000000000001'
with connect(os.environ['APPSEC_DATABASE_URL']) as conn:
    hosted_migrate(conn)
    aid,rid,pid=[str(uuid.uuid4()) for _ in range(3)]
    conn.execute('INSERT INTO applications VALUES (%s,%s,%s)',(aid,org,'posture-demo'))
    conn.execute('INSERT INTO repositories VALUES (%s,%s,%s)',(rid,aid,'demo/m4'))
    conn.execute('INSERT INTO hosted_policies(id,org_id,created_by,body) VALUES (%s,%s,%s,%s)',(pid,org,admin,Jsonb(policy)))
    state=p.initial(aid,'staging','demo/m4',policy)
    provider=LocalGit(root)
    at=datetime.now(timezone.utc)-timedelta(hours=1)
    p.tick(state,provider,at.isoformat())
    base=provider.head();regression=provider.commit_file(base,'settings.py',source.replace('7200','0'),'introduce regression')
    provider.git('update-ref','refs/heads/main',regression,base)
    at=datetime.now(timezone.utc);p.tick(state,provider,at.isoformat())
    p.audit(state,'schedule_created',at.isoformat(),actor=admin,hosted_policy_id=pid,policy_version=p.fingerprint(policy))
    conn.execute('INSERT INTO posture_schedules VALUES (%s,%s,%s,%s,%s,now())',(rid,'staging',aid,'local-demo',Jsonb(state)))
    save(conn,rid,'staging',state)
print('Created posture-demo / staging with passing baseline, regression and open finding. Use dashboard to propose and approve.')
