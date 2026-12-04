"""Create a sanitized blocked run for the local web demonstration."""
import json
from pathlib import Path

from appsec.core import target
from appsec.milestone2 import load, make_run, resolve

root=Path('examples/m2')
e=load(root/'evidence-a.json')
for observation in e.values():observation['repository']='demo/web'
r=make_run('web-blocked',resolve(load(root/'baseline.json'),load(root/'repo-a.json')),target('demo/web','a'*40),e,{'version':1,'exceptions':[]},'2026-12-04T00:00:00Z')
Path('runs').mkdir(exist_ok=True)
Path('runs/hosted-blocked.json').write_text(json.dumps(r,indent=2)+'\n')
print('runs/hosted-blocked.json (synthetic, blocked, no exceptions)')
