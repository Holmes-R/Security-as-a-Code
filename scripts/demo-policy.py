"""Synthetic offline inheritance/simulation/distribution demonstration; no external writes."""

import json
from pathlib import Path

import yaml

from appsec import policy_management as pm
from appsec.adapters import django_source
from appsec.core import canonical, digest, target
from appsec.milestone2 import make_run
from appsec.policy_cli import pull


def main():
    out=Path('runs/policy-demo');out.mkdir(parents=True,exist_ok=True)
    context={'applications':'example','environments':'production','business_units':'platform','teams':'web'}
    base=pm.templates()[0]['policy']
    base['id']='organization-baseline';base['controls'].pop('secrets.no_findings')
    child=json.loads(json.dumps(base));child['id']='application-policy';child['level']='application'
    child['controls']['django.hsts']['parameters']['min_seconds']=7200
    for name,doc in [('organization',base),('application',child)]:
        (out/(name+'.yaml')).write_text(yaml.safe_dump(doc,sort_keys=False))
    t=target('example/repository','a'*40)
    e=django_source('SECURE_HSTS_SECONDS = 3600\n','settings.py',t)
    original=make_run('original-policy-run',pm.effective([base],context)['effective'],t,{'django.hsts':e},{'version':1,'exceptions':[]},'2026-12-04T00:00:00Z')
    (out/'run.json').write_bytes(canonical(original)+b'\n')
    proposed=pm.effective([base,child],context)
    simulation=pm.simulate(proposed,original,'2026-12-05T00:00:00Z')
    (out/'simulation.json').write_bytes(canonical(simulation)+b'\n')
    bundle=pm.bundle([base,child],context);pin=digest(canonical(bundle))
    (out/'bundle.json').write_bytes(canonical(bundle)+b'\n');(out/'pin.txt').write_text(pin+'\n')
    pull(str(out/'bundle.json'),pin,out/'cache')
    pull('',pin,out/'cache',offline=True)
    print(json.dumps({'current_gate':simulation['current']['gate'],'proposed_gate':simulation['proposed']['gate'],'newly_failing':simulation['newly_failing'],'origin':proposed['origins']['django.hsts']['min_seconds'],'offline_pin_verified':pin,'artifacts':str(out)},indent=2))


if __name__=='__main__':main()
