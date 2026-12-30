"""Reproducible stale-evidence receipt fixture; no providers or hosted writes."""
import json
from pathlib import Path

from appsec import policy_management as pm
from appsec.adapters import django_source
from appsec.core import canonical, digest, target
from appsec.milestone2 import make_run
from appsec.receipts import create, replay

out=Path('runs/receipt-demo');out.mkdir(parents=True,exist_ok=True)
policy=pm.parse(Path('examples/policies/organization.yaml').read_text())
context={'applications':'example','environments':'production','business_units':'default','teams':'default'}
inner=pm.bundle([policy],context)
bundle={'version':2,'policy_bundle':inner,'max_age_seconds':{'django.hsts':3600}}
pin=digest(canonical(bundle))
t=target('synthetic/receipt','a'*40)
evidence={'django.hsts':django_source('SECURE_HSTS_SECONDS = 3600\n','settings.py',t)}
source=make_run('stale-example',inner['resolved']['effective'],t,evidence,{'version':1,'exceptions':[]},'2026-12-04T00:00:00Z')
receipt=create(source,bundle,pin,'2026-12-05T00:00:00Z')
assert source['decision']['gate']=='allow' and replay(receipt,pin,'a'*40)['gate']=='block'
for name,body in [('source',source),('bundle',bundle),('receipt',receipt)]:
    (out/(name+'.json')).write_bytes(canonical(body)+b'\n')
(out/'pin.txt').write_text(pin+'\n')
print(json.dumps({'legacy':source['decision']['gate'],'receipt':receipt['decision'],'pin':pin},indent=2))
