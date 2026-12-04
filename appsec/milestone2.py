"""Version 2 policy resolution and deterministic, offline decision snapshots."""
import copy
from datetime import datetime, timezone
import json
from pathlib import Path, PurePosixPath
import re
import yaml
from .catalog import CATALOG, RANK
from .core import InputError, UniqueLoader, canonical, digest, evidence as v1_evidence, fields, target


def load(path):
    try:
        return yaml.load(Path(path).read_text(), Loader=UniqueLoader)
    except (OSError, yaml.YAMLError, RecursionError):
        raise InputError('input: unreadable or invalid YAML/JSON') from None


def check_policy(p):
    fields(p, ['version', 'application', 'controls'], 'policy')
    if type(p['version']) is not int or p['version'] != 2:
        raise InputError('policy.version: expected 2')
    if type(p['application']) is not str or not re.fullmatch(r'[\w.-]{1,100}', p['application']):
        raise InputError('policy.application: invalid identifier')
    if type(p['controls']) is not dict:
        raise InputError('policy.controls: expected mapping')
    for cid, c in p['controls'].items():
        if cid not in CATALOG:
            raise InputError('policy.controls: unknown control')
        path = 'policy.controls.' + cid
        fields(c, ['mandatory', 'scope', 'parameters'], path)
        if type(c['mandatory']) is not bool or c['scope'] != 'committed-tree':
            raise InputError(path + ': invalid mandatory or scope')
        params = c['parameters']
        fields(params, CATALOG[cid]['parameters'], path + '.parameters')
        if cid == 'semgrep.severity_threshold' and (type(params['threshold']) is not str or params['threshold'] not in RANK):
            raise InputError(path + '.parameters.threshold: invalid severity')
        if cid == 'django.hsts':
            n, name = params['min_seconds'], params['settings_path']
            if type(n) is not int or n < 0:
                raise InputError(path + '.parameters.min_seconds: expected nonnegative integer')
            if type(name) is not str or not re.fullmatch(r'[A-Za-z0-9_./-]+\.py', name) or PurePosixPath(name).is_absolute() or '..' in PurePosixPath(name).parts:
                raise InputError(path + '.parameters.settings_path: invalid relative path')
    return p


def resolve(base, repo):
    check_policy(base); check_policy(repo)
    result = copy.deepcopy(base)
    result['application'] = repo['application']
    sources = {cid: {k: 'baseline' for k in ['mandatory', 'scope', *c['parameters']]} for cid, c in base['controls'].items()}
    for cid, c in repo['controls'].items():
        if cid in result['controls']:
            old = result['controls'][cid]
            bad = old['mandatory'] and not c['mandatory']
            if cid == 'semgrep.severity_threshold':
                bad |= RANK[c['parameters']['threshold']] > RANK[old['parameters']['threshold']]
            if cid == 'django.hsts':
                bad |= c['parameters']['min_seconds'] < old['parameters']['min_seconds'] or c['parameters']['settings_path'] != old['parameters']['settings_path']
            if bad:
                raise InputError('policy.controls.' + cid + ': attempted weakening of baseline')
            sources[cid] = {k: ('baseline' if (old['parameters'].get(k, old.get(k)) == c['parameters'].get(k, c.get(k))) else 'repository') for k in ['mandatory', 'scope', *c['parameters']]}
        else:
            sources[cid] = {k: 'repository' for k in ['mandatory', 'scope', *c['parameters']]}
        result['controls'][cid] = copy.deepcopy(c)
    return {'policy': result, 'sources': sources}


def instant(value):
    try:
        d = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if d.tzinfo is None: raise ValueError()
        return d.astimezone(timezone.utc)
    except (ValueError, TypeError, AttributeError):
        raise InputError('timestamp: expected ISO-8601 with timezone') from None


def exceptions(snapshot):
    fields(snapshot, ['version', 'exceptions'], 'exceptions')
    if type(snapshot['version']) is not int or snapshot['version'] != 1 or type(snapshot['exceptions']) is not list:
        raise InputError('exceptions.version: expected 1 and list')
    seen = set()
    for x in snapshot['exceptions']:
        fields(x, ['id','repository','control','scope','owner','approver','reason','expires_at'], 'exceptions[]')
        if any(type(v) is not str or not v.strip() for v in x.values()) or x['id'] in seen or x['control'] not in CATALOG or x['scope'] != 'committed-tree':
            raise InputError('exceptions[]: invalid approval')
        instant(x['expires_at']); seen.add(x['id'])
    return snapshot


def observation(cid, t, e):
    if cid == 'secrets.no_findings':
        v1_evidence(e)
        if e['scanner']['version'] != t['scanner_version'] or e['scanner']['ruleset_version'] != t['ruleset_version']:
            raise InputError('evidence.scanner: mismatch')
        return e
    fields(e, ['version','type','repository','commit','scope','status','scanner','data'], 'evidence')
    if type(e['version']) is not int or e['version'] != 2 or e['type'] != CATALOG[cid]['evidence_type']:
        raise InputError('evidence.version: incompatible type')
    fields(e['scanner'], ['version','ruleset_version'], 'evidence.scanner')
    if any(type(v) is not str or not v for v in e['scanner'].values()): raise InputError('evidence.scanner: invalid')
    if cid == 'semgrep.severity_threshold':
        fields(e['data'], ['severities'], 'evidence.data')
        if type(e['data']['severities']) is not list or any(type(s) is not str or s not in RANK for s in e['data']['severities']):
            raise InputError('evidence.data.severities: unknown severity')
    else:
        fields(e['data'], ['seconds','settings_path'], 'evidence.data')
        if not (e['data']['seconds'] is None and e['status'] != 'complete') and (type(e['data']['seconds']) is not int or e['data']['seconds'] < 0): raise InputError('evidence.data.seconds: unresolved')
    return e


def decisions(effective, t, observations, approvals, at):
    check_policy(effective['policy']); exceptions(approvals); now = instant(at)
    results = []
    for cid, c in sorted(effective['policy']['controls'].items()):
        e = observations.get(cid)
        decision, reason = 'unknown', 'matching complete evidence unavailable'
        try:
            observation(cid, t, e)
            if any(e[k] != t[k] for k in ('repository','commit','scope')) or e['status'] != 'complete': raise InputError('mismatch')
            if cid == 'secrets.no_findings': passed = not e['findings']
            elif cid == 'semgrep.severity_threshold': passed = all(RANK[s] < RANK[c['parameters']['threshold']] for s in e['data']['severities'])
            else:
                if e['data']['settings_path'] != c['parameters']['settings_path']: raise InputError('wrong setting')
                passed = e['data']['seconds'] >= c['parameters']['min_seconds']
            decision = 'pass' if passed else 'fail'
            reason = CATALOG[cid]['explanation'] if passed else 'inspected evidence violates configured requirement'
        except (InputError, TypeError, KeyError, ValueError): pass
        active = [x['id'] for x in approvals['exceptions'] if x['repository'] == t['repository'] and x['control'] == cid and x['scope'] == t['scope'] and now < instant(x['expires_at'])]
        changed = bool(c['mandatory'] and decision != 'pass' and active)
        results.append({'control_id':cid,'decision':decision,'reason':reason,'evidence_ref':digest(canonical(e)) if e else 'unavailable','exception_ids':active,'exception_changed_gate':changed,'gate':'allow' if not c['mandatory'] or decision == 'pass' or changed else 'block'})
    return {'results':results,'gate':'block' if any(r['gate']=='block' for r in results) else 'allow'}


def bundle_version():
    return digest(b''.join((Path(__file__).parent / f).read_bytes() for f in ['milestone2.py','catalog.py','core.py']))


def make_run(run_id, effective, t, observations, approvals, at):
    # Refuse arbitrary exported fields; malformed evidence becomes unavailable.
    clean = {}
    for cid in effective['policy']['controls']:
        try: clean[cid] = observation(cid, t, observations.get(cid))
        except (InputError, KeyError, TypeError, ValueError): clean[cid] = None
    return {'version':2,'run_id':run_id,'effective':effective,'target':t,'evidence':clean,'exceptions':exceptions(approvals),'evaluated_at':instant(at).isoformat(),'bundle_version':bundle_version(),'decision':decisions(effective,t,clean,approvals,at)}


def replay(run):
    if run.get('version') != 2 or run.get('bundle_version') != bundle_version():
        raise InputError('run.bundle_version: use the archived evaluator version')
    result = decisions(run['effective'],run['target'],run['evidence'],run['exceptions'],run['evaluated_at'])
    if result != run['decision']: raise InputError('run.decision: snapshot integrity mismatch')
    return result
