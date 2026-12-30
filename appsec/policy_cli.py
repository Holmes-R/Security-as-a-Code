"""Offline-first advanced policy commands. Pins are trust inputs, not self-authenticating claims."""

import argparse
import json
import os
import re
import sys
import tempfile
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

import yaml

from . import policy_management as pm
from .core import InputError, UniqueLoader, canonical
from .receipts import create, verify_policy
from .receipts import replay as replay_receipt


def read(path):
    return yaml.load(Path(path).read_text(),Loader=UniqueLoader)


def cached(cache, pin):
    if not re.fullmatch(r'[a-f0-9]{64}',pin):
        raise InputError('bundle.pin: expected SHA-256')
    return cache/(pin+'.json')


def pull(source, pin, cache, offline=False):
    path = cached(cache,pin)
    if path.exists():
        body=json.loads(path.read_bytes())
        verify_policy(body,pin)
        return body
    if offline:
        raise InputError('bundle.cache: pinned version unavailable offline')
    if source.startswith('https://'):
        parsed=urlparse(source)
        if parsed.username or parsed.password:
            raise InputError('bundle.source: credentials in URL forbidden')
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                raise InputError('bundle.source: redirects forbidden')
        headers={}
        token=os.environ.get('APPSEC_POLICY_TOKEN')
        if token:
            headers['X-Forwarded-Access-Token']=token
        with urllib.request.build_opener(NoRedirect()).open(urllib.request.Request(source,headers=headers),timeout=20) as response:
            data=response.read(2*1024*1024+1)
    elif '://' in source:
        raise InputError('bundle.source: HTTPS or local export required')
    else:
        data=Path(source).read_bytes()
    if len(data)>2*1024*1024:
        raise InputError('bundle: too large')
    body=json.loads(data)
    if isinstance(body,dict) and 'bundle' in body:
        body=body['bundle']
    verify_policy(body,pin)
    cache.mkdir(parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=cache,delete=False) as tmp:
        tmp.write(canonical(body)+b'\n')
        temporary=tmp.name
    try:
        os.replace(temporary,path)
    finally:
        if os.path.exists(temporary):os.unlink(temporary)
    return body


def main(argv):
    parser=argparse.ArgumentParser(prog='appsec policy')
    commands=parser.add_subparsers(dest='command',required=True)
    for name in ('list','history'):
        p=commands.add_parser(name);p.add_argument('--cache',default='.appsec/policies')
    for name in ('show','pull'):
        p=commands.add_parser(name);p.add_argument('--cache',default='.appsec/policies');p.add_argument('--pin',required=True)
        if name=='pull':p.add_argument('--source',default='');p.add_argument('--offline',action='store_true')
    p=commands.add_parser('validate');p.add_argument('policy');p.add_argument('--migrate',action='store_true')
    for name in ('resolve','simulate','evaluate'):
        p=commands.add_parser(name);p.add_argument('--policy',action='append',default=[]);p.add_argument('--application',required=True);p.add_argument('--environment',required=True);p.add_argument('--business-unit',default='default');p.add_argument('--team',default='default')
        p.add_argument('--bundle');p.add_argument('--pin')
        if name in ('simulate','evaluate'):p.add_argument('--run',required=True);p.add_argument('--at',required=True);p.add_argument('--approvals');p.add_argument('--receipt',action='store_true')
    p=commands.add_parser('replay-receipt');p.add_argument('--run',required=True);p.add_argument('--pin',required=True);p.add_argument('--commit',required=True)
    p=commands.add_parser('diff');p.add_argument('before');p.add_argument('after')
    args=parser.parse_args(argv)
    try:
        if args.command in ('list','history'):
            result=[]
            for path in sorted(Path(args.cache).glob('*.json')):
                body=json.loads(path.read_bytes())
                if pm.digest(canonical(body)) != path.stem:
                    raise InputError('bundle.cache: integrity mismatch')
                compatible=True
                try:verify_policy(body,path.stem)
                except pm.PolicyError:compatible=False
                result.append({'sha256':path.stem,'policies':body.get('policy_bundle',body)['resolved']['policies'],'compatible':compatible})
        elif args.command in ('pull','show'):
            result=pull(getattr(args,'source',''),args.pin,Path(args.cache),getattr(args,'offline',True))
        elif args.command=='replay-receipt':
            result=replay_receipt(read(args.run),args.pin,args.commit)
            print(json.dumps(result,indent=2));return int(result['gate']=='block')
        elif args.command=='validate':
            result=pm.migrate(read(args.policy)) if args.migrate else pm.parse(Path(args.policy).read_text())
        elif args.command=='diff':
            left,right=pm.parse(Path(args.before).read_text()),pm.parse(Path(args.after).read_text())
            result={'changes':pm.diff(left,right),'before_digest':pm.digest(canonical(left)),'after_digest':pm.digest(canonical(right))}
        else:
            context={'applications':args.application,'environments':args.environment,'business_units':args.business_unit,'teams':args.team}
            if args.bundle:
                if not args.pin:raise InputError('bundle.pin: required')
                body,_=verify_policy(read(args.bundle),args.pin)
                if body['context']!=context:raise InputError('bundle.context: mismatch')
                resolved=body['resolved']
            else:
                resolved=pm.effective([pm.parse(Path(p).read_text()) for p in args.policy],context)
            result=resolved if args.command=='resolve' else pm.simulate(resolved,read(args.run),args.at,read(args.approvals) if args.approvals else None)
            if args.command=='evaluate':
                if not args.bundle or not args.pin:
                    raise InputError('bundle: pinned published bundle required for evaluation')
                result={'version':1,'bundle_digest':args.pin,'evaluated_at':args.at,'source_run':result['run_id'],'decision':result['proposed']}
                if args.receipt:result=create(read(args.run),read(args.bundle),args.pin,args.at,read(args.approvals) if args.approvals else None)
                print(json.dumps(result,indent=2))
                return 0 if result['decision']['gate']=='allow' else 1
        print(json.dumps(result,indent=2))
        return 0
    except pm.PolicyError as exc:
        print(json.dumps({'error':exc.diagnostic}),file=sys.stderr)
        return 2
    except (InputError,OSError,ValueError,TypeError,KeyError,yaml.YAMLError):
        print('policy operation failed: invalid, conflicting or unavailable input; validate source and pinned version',file=sys.stderr)
        return 2
