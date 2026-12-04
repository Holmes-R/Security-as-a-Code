"""Additive policy v3 compiler. Historical evaluators remain byte-for-byte unchanged."""

import copy
import json
import re
from pathlib import Path

import yaml

from .catalog import CATALOG
from .core import InputError, UniqueLoader, canonical, digest
from .milestone2 import (
    bundle_version,
    check_policy,
    decisions,
    exceptions,
    replay,
    resolve,
)

LEVELS = ['organization', 'business_unit', 'team', 'application', 'environment']
SCHEMA = json.loads(Path(__file__).with_name('policy-v3.schema.json').read_text())


class PolicyError(InputError):
    def __init__(self, path, message, line=1, column=1):
        self.diagnostic = {'path': path, 'message': message, 'line': line, 'column': column}
        super().__init__(f'{path}: {message} (line {line}, column {column})')


def _schema(value, schema, path='policy'):
    types = {'object':dict, 'array':list, 'string':str, 'integer':int, 'boolean':bool}
    kind = schema.get('type')
    if kind and type(value) is not types[kind]:
        raise PolicyError(path, f'expected {kind}')
    if 'const' in schema and (type(value) is not type(schema['const']) or value != schema['const']):
        raise PolicyError(path, 'unsupported value')
    if 'enum' in schema and value not in schema['enum']:
        raise PolicyError(path, 'unsupported value')
    if kind == 'object':
        props = schema['properties']
        if set(value) - set(props):
            raise PolicyError(path, 'unknown field or control')
        for key in schema.get('required', []):
            if key not in value:
                raise PolicyError(path + '.' + key, 'required field')
        for key, child in value.items():
            _schema(child, props[key], path + '.' + key)
    elif kind == 'array':
        if len(value) > schema.get('maxItems', 100):
            raise PolicyError(path, 'too many items')
        for i, child in enumerate(value):
            _schema(child, schema['items'], path + f'[{i}]')
        if schema.get('uniqueItems') and len(set(value)) != len(value):
            raise PolicyError(path, 'duplicate values')
    elif kind == 'string':
        if not schema.get('minLength', 0) <= len(value) <= schema.get('maxLength', 100000):
            raise PolicyError(path, 'invalid length')
        if 'pattern' in schema and not re.fullmatch(schema['pattern'], value):
            raise PolicyError(path, 'invalid format')
    elif kind == 'integer' and value < schema.get('minimum', 0):
        raise PolicyError(path, 'below minimum')


def validate(document):
    _schema(document, SCHEMA)
    try:
        check_policy(compile_policy(document, 'validation'))
    except InputError:
        raise PolicyError('policy.controls.django.hsts.parameters.settings_path','invalid relative settings path') from None
    return document


def parse(text):
    if len(text.encode()) > 128000:
        raise PolicyError('policy', 'document too large')
    marks = {}
    try:
        if any(isinstance(token,yaml.tokens.AliasToken) for token in yaml.scan(text)):
            raise PolicyError('policy','YAML aliases are unsupported')
        root = yaml.compose(text)
        def walk(node, path, ancestors=()):
            if node is None:
                return
            if len(ancestors)>32:
                raise PolicyError('policy','nesting limit exceeded')
            if id(node) in ancestors:
                raise PolicyError(path, 'recursive YAML is unsupported')
            marks[path] = (node.start_mark.line + 1, node.start_mark.column + 1)
            if isinstance(node, yaml.MappingNode):
                seen = set()
                for key, val in node.value:
                    if not isinstance(key, yaml.ScalarNode) or key.tag != 'tag:yaml.org,2002:str':
                        raise PolicyError(path, 'string keys required', key.start_mark.line+1,key.start_mark.column+1)
                    if key.value in seen:
                        raise PolicyError(path, 'duplicate key', key.start_mark.line+1,key.start_mark.column+1)
                    seen.add(key.value)
                    walk(val,path+'.'+key.value,(*ancestors,id(node)))
            elif isinstance(node,yaml.SequenceNode):
                for i, val in enumerate(node.value):
                    walk(val,path+f'[{i}]',(*ancestors,id(node)))
        walk(root,'policy')
        doc = yaml.load(text,Loader=UniqueLoader)
        validate(doc)
        return doc
    except PolicyError as exc:
        if exc.diagnostic['line'] == 1:
            exc.diagnostic['line'],exc.diagnostic['column'] = marks.get(exc.diagnostic['path'],(1,1))
        raise
    except yaml.YAMLError as exc:
        mark=getattr(exc,'problem_mark',None)
        raise PolicyError('policy','invalid YAML',mark.line+1 if mark else 1,mark.column+1 if mark else 1) from None
    except (RecursionError, TypeError, ValueError):
        raise PolicyError('policy','invalid YAML') from None


def compile_policy(doc, application):
    return {'version':2, 'application':application, 'controls':{
        cid:{k:copy.deepcopy(c[k]) for k in ('mandatory','scope','parameters')} for cid,c in doc['controls'].items()}}


def migrate(doc, policy_id='migrated-policy'):
    """Explicit conversion; existing files and records are never rewritten."""
    old = copy.deepcopy(doc)
    if type(old) is not dict:
        raise PolicyError('policy','expected mapping')
    if type(old.get('version')) is not int:
        raise PolicyError('policy.version','integer version required')
    if old.get('version') == 3:
        return validate(old)
    if old.get('version') == 1:
        from .core import CONTROL
        if set(old) != {'version','application','controls'} or set(old['controls']) != {CONTROL}:
            raise PolicyError('policy','invalid version 1 policy')
        if old['controls'][CONTROL] != {'mandatory':True,'scope':'committed-tree'}:
            raise PolicyError('policy.controls','invalid version 1 control')
        old['version'] = 2
        old['controls'][CONTROL]['parameters'] = {}
    check_policy(old)
    result = {'version':3,'id':policy_id,'revision':1,'level':'organization',
              'metadata':{'description':'Migrated policy','owner':'unassigned','tags':[]},
              'selectors':{'applications':[old['application']],'environments':['*'],'business_units':['*'],'teams':['*']},
              'controls':{},'evaluation':{'unknown':'block','mode':'all'},'exception_refs':[]}
    for cid, c in old['controls'].items():
        result['controls'][cid] = dict(c,evidence={'type':CATALOG[cid]['evidence_type'],'scanner_versions':[],'ruleset_versions':[]})
    return validate(result)


def matches(doc, context):
    return all('*' in values or context.get(key) in values for key,values in doc['selectors'].items())


def effective(policies, context):
    for doc in policies:
        validate(doc)
    selected = sorted([p for p in policies if matches(p,context)],key=lambda p:(LEVELS.index(p['level']),p['id'],p['revision']))
    if not selected or selected[0]['level'] != 'organization':
        raise PolicyError('hierarchy.organization','matching trusted organization policy required')
    levels = [p['level'] for p in selected]
    if len(levels) != len(set(levels)):
        raise PolicyError('hierarchy','multiple matching policies at the same level; narrow selectors')
    compiled = {'version':2,'application':context['applications'],'controls':{}}
    origins, evidence, refs, ref_origins = {}, {}, set(), {}
    for doc in selected:
        incoming = compile_policy(doc,context['applications'])
        try:
            merged = resolve(compiled,incoming)['policy']
        except InputError:
            raise PolicyError('hierarchy.'+doc['level'],'conflict: child weakens a requirement or changes evidence scope') from None
        origin = {'policy_id':doc['id'],'revision':doc['revision'],'level':doc['level'],'digest':digest(canonical(doc))}
        for cid,c in doc['controls'].items():
            old = compiled['controls'].get(cid)
            flattened = {'mandatory':c['mandatory'],'scope':c['scope'],**c['parameters']}
            old_flat = {} if old is None else {'mandatory':old['mandatory'],'scope':old['scope'],**old['parameters']}
            origins.setdefault(cid,{})
            for key,value in flattened.items():
                if key not in origins[cid] or old_flat.get(key) != value:
                    origins[cid][key] = origin
            requirement = c['evidence']
            previous = evidence.get(cid)
            for key in ('type','scanner_versions','ruleset_versions'):
                if previous and key != 'type' and previous[key] and (not requirement[key] or not set(requirement[key]) <= set(previous[key])):
                    raise PolicyError('hierarchy.'+doc['level']+'.controls.'+cid+'.evidence.'+key,'child broadens accepted evidence')
                if not previous or previous[key] != requirement[key]:
                    origins[cid]['evidence.'+key] = origin
            evidence[cid] = copy.deepcopy(requirement)
        compiled = merged
        refs.update(doc['exception_refs'])
        for reference in doc['exception_refs']:
            ref_origins.setdefault(reference,origin)
    return {'version':1,'effective':{'policy':compiled,'sources':{cid:{key:'baseline' for key in values if not key.startswith('evidence.')} for cid,values in origins.items()}},
            'origins':origins,'evidence_requirements':evidence,'exception_refs':sorted(refs),'exception_origins':ref_origins,
            'evaluation':{'unknown':'block','mode':'all'},'evaluation_origin':{'policy_id':selected[0]['id'],'revision':selected[0]['revision']},
            'policies':[{'id':p['id'],'revision':p['revision'],'digest':digest(canonical(p))} for p in selected]}


def evaluate(resolved, target, evidence, approvals, at):
    exceptions(approvals)
    accepted = copy.deepcopy(evidence)
    for cid,req in resolved['evidence_requirements'].items():
        e = accepted.get(cid)
        if not isinstance(e,dict):
            continue
        scanner = e.get('scanner',{})
        if any(req[key] and scanner.get(field) not in req[key] for key,field in [('scanner_versions','version'),('ruleset_versions','ruleset_version')]):
            accepted[cid] = None
    trusted = {'version':1,'exceptions':[x for x in approvals['exceptions'] if x['id'] in resolved['exception_refs']]}
    return decisions(resolved['effective'],target,accepted,trusted,at)


def simulate(resolved, run, at, approvals=None):
    current = replay(run)
    proposed = evaluate(resolved,run['target'],run['evidence'],approvals or {'version':1,'exceptions':[]},at)
    old = {r['control_id']:r['decision'] for r in current['results']}
    return {'run_id':run['run_id'],'application':resolved['effective']['policy']['application'],'evaluated_at':at,'original_evaluated_at':run['evaluated_at'],
            'current':current,'proposed':proposed,'gate_changed':current['gate'] != proposed['gate'],
            'newly_failing':[r['control_id'] for r in proposed['results'] if r['decision']=='fail' and old.get(r['control_id'])!='fail'],
            'newly_passing':[r['control_id'] for r in proposed['results'] if r['decision']=='pass' and old.get(r['control_id'])!='pass'],
            'unknown':[r['control_id'] for r in proposed['results'] if r['decision']=='unknown']}


def compiler_version():
    return 'appsec-policy-v3.1:'+digest(Path(__file__).read_bytes()+canonical(SCHEMA))


def bundle(policies, context):
    return {'version':1,'compiler':compiler_version(),'evaluator':bundle_version(),'policies':policies,'context':context,'resolved':effective(policies,context)}


def verify_bundle(body, expected_digest):
    if type(body) is not dict:
        raise PolicyError('bundle','expected mapping')
    if digest(canonical(body)) != expected_digest:
        raise PolicyError('bundle.digest','integrity mismatch')
    if set(body) != {'version','compiler','evaluator','policies','context','resolved'} or body['version'] != 1 or body['compiler'] != compiler_version() or body['evaluator'] != bundle_version():
        raise PolicyError('bundle.version','incompatible compiler or evaluator; use archived executable')
    if effective(body['policies'],body['context']) != body['resolved']:
        raise PolicyError('bundle.resolved','resolution mismatch')
    return body


def registry():
    titles = ['Secret scanning','Static analysis severity','Django HSTS setting']
    entries = [{'id':cid,'title':title,'description':c['explanation'],'category':'secrets' if cid.startswith('secrets') else 'application',
             'parameter_schema':SCHEMA['properties']['controls']['properties'][cid]['properties']['parameters'],
             'evidence_type':c['evidence_type'],'adapters':[c['evidence_type']], 'scope':c['scope'],
             'remediation':['static-setting-pull-request'] if cid=='django.hsts' else [],
             'documentation':'docs/milestone-7.md#control-support','version':'1','lifecycle':'supported' if cid!='semgrep.severity_threshold' else 'partial'}
            for (cid,c),title in zip(CATALOG.items(),titles,strict=True)]
    entries.append({'id':'http.hsts_deployed','title':'Deployed HSTS header','description':'No deployed HTTP collector is available; this control cannot be activated.', 'category':'deployment','parameter_schema':{},'evidence_type':'unavailable','adapters':[], 'scope':'deployed-service','remediation':[], 'documentation':'docs/milestone-7.md#control-support','version':'0','lifecycle':'unavailable'})
    return entries


def templates():
    result = []
    for name in ['django','fastapi','rest-api','internal-service','public-facing','development','production']:
        old = {'version':2,'application':'example','controls':{'secrets.no_findings':{'mandatory':True,'scope':'committed-tree','parameters':{}}}}
        if name=='django':
            old['controls']['django.hsts'] = {'mandatory':True,'scope':'committed-tree','parameters':{'min_seconds':3600,'settings_path':'settings.py'}}
        doc = migrate(old,name)
        doc['selectors']['applications'] = ['*']
        if name in ('development','production'):
            doc['selectors']['environments'] = [name]
        result.append({'name':name,'policy':doc,'required_sources':[CATALOG[c]['evidence_type'] for c in doc['controls']]})
    return result


def publication_conflicts(active, candidate):
    """Reject overlapping same-level documents and incompatible parent/child requirements."""
    for other in active:
        if other['id']==candidate['id']:
            continue
        context = {}
        for key, left in other['selectors'].items():
            right = candidate['selectors'][key]
            overlap = set(left) & set(right)
            value = next(iter(sorted(overlap)),None)
            if value=='*':
                value='validation'
            if value is None and '*' in left and right:
                value=right[0]
            if value is None and '*' in right and left:
                value=left[0]
            if value is None:
                break
            context[key]=value
        if len(context)!=4:
            continue
        if other['level']==candidate['level']:
            raise PolicyError('hierarchy','overlapping policies at the same level')
        pair = sorted([copy.deepcopy(other),copy.deepcopy(candidate)],key=lambda p:LEVELS.index(p['level']))
        pair[0]['level']='organization'
        effective(pair,context)



def diff(before, after, path='policy'):
    if isinstance(before,dict) and isinstance(after,dict):
        changes=[]
        for key in sorted(set(before)|set(after)):
            changes.extend(diff(before.get(key),after.get(key),path+'.'+key))
        return changes
    return [] if before==after else [{'path':path,'before':before,'after':after}]
