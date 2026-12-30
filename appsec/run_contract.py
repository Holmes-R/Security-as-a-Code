"""Shared sanitized v2 ingestion contract, usable offline."""
import re

from .core import InputError, canonical, fields, target
from .milestone2 import make_run, replay


def validate_run(body):
    fields(body,['version','run_id','effective','target','evidence','exceptions','evaluated_at','bundle_version','decision'],'run')
    if type(body['run_id']) is not str or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',body['run_id']): raise InputError('run id')
    fields(body['effective'],['policy','sources'],'effective')
    # Reconstruct via core to prevent arbitrary fields, snippets or unrecognized evidence from storage.
    clean=make_run(body['run_id'],body['effective'],target(body['target']['repository'],body['target']['commit']),body['evidence'],body['exceptions'],body['evaluated_at'])
    expected_sources = {cid:{k for k in ['mandatory','scope',*c['parameters']]} for cid,c in clean['effective']['policy']['controls'].items()}
    sources=body['effective']['sources']
    if set(sources)!=set(expected_sources) or any(type(sources[cid]) is not dict or set(sources[cid])!=keys or any(v not in ('baseline','repository') for v in sources[cid].values()) for cid,keys in expected_sources.items()): raise InputError('sources')
    if canonical(clean)!=canonical(body): raise InputError('unsanitized or inconsistent run')
    for cid,e in body['evidence'].items():
        if e is None: continue
        if e['status'] not in ('complete','incomplete','interrupted','error'): raise InputError('evidence status')
        for value in e['scanner'].values():
            if type(value) is not str or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',value): raise InputError('scanner metadata')
        if cid == 'django.hsts' and e['data']['settings_path'] != body['effective']['policy']['controls'][cid]['parameters']['settings_path']: raise InputError('settings path')
    replay(body)
    return body
