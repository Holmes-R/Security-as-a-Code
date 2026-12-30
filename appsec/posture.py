"""HSTS drift and remediation state machine. All decisions use the existing evaluator."""
import ast
import copy
import difflib
import time
from datetime import timedelta

from .adapters import django_source, envelope
from .core import InputError, canonical, digest, target
from .milestone2 import check_policy, instant, make_run

CONTROL = 'django.hsts'


def fingerprint(value): return digest(canonical(value))


def check_state(state):
    if type(state.get('version')) is not int or state['version']!=1:raise InputError('posture.version: unsupported')


def initial(application, environment, repository, policy, interval=3600):
    check_policy(policy)
    if CONTROL not in policy['controls']: raise InputError('policy.controls.django.hsts: required')
    if type(interval) is not int or interval < 30: raise InputError('schedule.interval: minimum 30 seconds')
    return {'version':1,'application':application,'environment':environment,'repository':repository,'policy':copy.deepcopy(policy),'interval':interval,'runs':[],'events':{},'findings':[],'plans':{},'timeline':[],'slot':None,'attempt':0,'retry_at':None}


def audit(state, kind, at, **data):
    sequence=state.get('timeline_sequence',state['timeline'][-1]['sequence'] if state['timeline'] else 0)+1
    state['timeline_sequence']=sequence
    state['timeline'].append({'sequence':sequence,'event':kind,'at':instant(at).isoformat(),**data})


def effective(policy):
    return {'policy':policy,'sources':{cid:{k:'baseline' for k in ['mandatory','scope',*c['parameters']]} for cid,c in policy['controls'].items()}}


def collect(provider, state, revision, at, policy=None):
    started=time.perf_counter()
    policy=policy or state['policy']; t=target(state['repository'],revision)
    if state.get('trusted_policy'):
        from .receipts import verify_policy
        trusted=state['trusted_policy']
        inner,_=verify_policy(trusted['bundle'],trusted['pin'])
        policy=inner['resolved']['effective']['policy']
    path=policy['controls'][CONTROL]['parameters']['settings_path']
    try:
        source=provider.read(revision,path)
        evidence=django_source(source,path,t)
        error=None if evidence['status']=='complete' else 'static configuration unresolved'
    except Exception:  # noqa: BLE001 -- Trust boundary: arbitrary provider failures are sanitized and fail closed.
        evidence=envelope('django-static.v2',t,'1',digest(b'django-static-literal-v1'),'error',{'settings_path':path,'seconds':None})
        error='evidence collection failed; provider or collector unavailable'
    run=make_run(fingerprint([state['application'],state['environment'],revision,at,policy])[:32],effective(policy),t,{CONTROL:evidence},{'version':1,'exceptions':[]},at)
    if state.get('trusted_policy'):
        from .receipts import create
        trusted=state['trusted_policy']
        run=create(run,trusted['bundle'],trusted['pin'],at)
    decision=next(r for r in run['decision']['results'] if r['control_id']==CONTROL)
    return {'duration_seconds':time.perf_counter()-started,'application':state['application'],'environment':state['environment'],'control':CONTROL,'scope':'committed-tree','repository':state['repository'],'revision':revision,'policy_version':fingerprint(policy),'collector':evidence['scanner'],'run':run,'decision':decision['decision'],'collection_error':error}


def classify(old, new):
    if old is None:return {'kind':'initial_observation','factors':[]}
    if any(old[k]!=new[k] for k in ('application','environment','control','scope','repository')):
        return {'kind':'incompatible','factors':[]}
    before=old['run']['evidence'][CONTROL]; after=new['run']['evidence'][CONTROL]
    factors=[]
    if old['policy_version']!=new['policy_version']:factors.append('policy_change')
    if old['collector']!=new['collector']:factors.append('collector_change')
    if after['status']!='complete':factors.append('evidence_collection_failure' if after['status']=='error' else 'loss_of_evidence')
    elif before['status']!='complete':factors.append('evidence_restored')
    elif before['data']!=after['data']:factors.append('observed_configuration_change')
    return {'kind':'uncertain_multiple_inputs' if len(factors)>1 else factors[0] if factors else 'unchanged','factors':factors}


def record(state, event_id, observation, at):
    h=fingerprint({k:v for k,v in observation.items() if k!='duration_seconds'})
    if event_id in state['events']:
        if state['events'][event_id]!=h:raise InputError('event: conflicting delivery')
        return
    previous=state['runs'][-1] if state['runs'] else None
    drift=classify(previous,observation)
    state['events'][event_id]=h;state['runs'].append(observation)
    audit(state,'evaluation',at,event_id=event_id,revision=observation['revision'],decision=observation['decision'],drift=drift,collection_error=observation['collection_error'])
    if observation['decision']!='pass':
        finding=next((f for f in reversed(state['findings']) if f['status']=='open'),None)
        if finding is None:
            finding={'id':fingerprint([state['application'],state['environment'],len(state['findings'])]),'control':CONTROL,'scope':observation['scope'],'status':'open','first_run':observation['run']['run_id']}
            state['findings'].append(finding)
        finding.update(last_run=observation['run']['run_id'],reason=observation['collection_error'] or observation['decision'],drift=drift)
    # An ordinary passing observation cannot close a finding. Only verify() can.


def tick(state, provider, at):
    check_state(state)
    now=instant(at); slot=int(now.timestamp())//state['interval']
    if state['slot']==slot:
        if not state['retry_at'] or now < instant(state['retry_at']) or state['attempt']>=3:return False
    else:state.update(slot=slot,attempt=0,retry_at=None)
    state['attempt']+=1
    event=f"schedule:{slot}:{state['attempt']}"
    try:revision=provider.head()
    except Exception:  # noqa: BLE001 -- Trust boundary: arbitrary provider failures are sanitized and fail closed.
        audit(state,'collector_failure',at,event_id=event,reason='repository revision unavailable')
        state['retry_at']=(now+timedelta(seconds=10*state['attempt'])).isoformat();return True
    observation=collect(provider,state,revision,at)
    record(state,event,observation,at)
    state['retry_at']=(now+timedelta(seconds=10*state['attempt'])).isoformat() if observation['collection_error'] else None
    return True


def patch_hsts(source, path, minimum, state, base):
    t=target(state['repository'],base)
    evidence=django_source(source,path,t)
    if evidence['status']!='complete':raise InputError('manual action: dynamic or unsupported settings module')
    tree=ast.parse(source);matches=[]
    for node in tree.body:
        names=node.targets if isinstance(node,ast.Assign) else [node.target] if isinstance(node,ast.AnnAssign) else []
        if any(isinstance(n,ast.Name) and n.id=='SECURE_HSTS_SECONDS' for n in names):matches.append(node)
    if len(matches)!=1:raise InputError('manual action: setting missing or repeated/ambiguous')
    node=matches[0]
    if isinstance(node,ast.Assign) and (len(node.targets)!=1 or not isinstance(node.targets[0],ast.Name)):
        raise InputError('manual action: chained assignment unsupported')
    value=node.value
    if evidence['data']['seconds']>=minimum:raise InputError('manual action: no HSTS regression at current revision')
    # AST offsets are UTF-8 byte offsets. Replace only the numeric literal, preserving all other bytes.
    lines=source.encode().splitlines(keepends=True)
    if value.lineno!=value.end_lineno:raise InputError('manual action: multiline literal unsupported')
    i=value.lineno-1;line=lines[i]
    lines[i]=line[:value.col_offset]+str(minimum).encode()+line[value.end_col_offset:]
    updated=b''.join(lines).decode()
    diff=''.join(difflib.unified_diff(source.splitlines(keepends=True),updated.splitlines(keepends=True),fromfile='a/'+path,tofile='b/'+path,n=0))
    return updated,diff


def plan(state, provider, finding_id, actor, at):
    check_state(state)
    finding=next((f for f in state['findings'] if f['id']==finding_id and f['status']=='open'),None)
    if finding is None:raise InputError('finding: open finding required')
    base=provider.head();params=state['policy']['controls'][CONTROL]['parameters'];path=params['settings_path']
    try:
        source=provider.read(base,path)
        updated,diff=patch_hsts(source,path,params['min_seconds'],state,base)
    except InputError as exc:
        audit(state,'manual_action',at,finding=finding_id,reason=str(exc));return {'status':'manual','reason':str(exc)}
    content={'version':1,'integration_version':getattr(provider,'configuration_digest',state.get('integration_version','legacy')),'repository':state['repository'],'application':state['application'],'environment':state['environment'],'file':path,'base_commit':base,'policy_version':fingerprint(state['policy']),'policy':copy.deepcopy(state['policy']),'control':CONTROL,'scope':'committed-tree','collector':django_source(source,path,target(state['repository'],base))['scanner'],'finding':finding_id,'before_sha256':digest(source.encode()),'after_sha256':digest(updated.encode()),'diff':diff,'expected':{'decision':'pass','minimum_seconds':params['min_seconds']}}
    pid=fingerprint(content)
    if pid not in state['plans']:
        for old in state['plans'].values():
            if old['content']['finding']==finding_id and old['status'] in ('proposed','approved','stale','failed','pr_open','verification_failed'):
                old['status']='superseded'
                audit(state,'plan_superseded',at,plan=old['digest'],replacement=pid)
        state['plans'][pid]={'digest':pid,'content':content,'status':'proposed','proposed_by':actor,'approval':None,'pr':None,'verification_events':{}}
        audit(state,'plan_proposed',at,plan=pid,finding=finding_id)
    return state['plans'][pid]


def approve(state, pid, actor, approved, at, supplied_digest):
    check_state(state)
    p=state['plans'][pid]
    if p['status']!='proposed' or supplied_digest!=pid or fingerprint(p['content'])!=pid:raise InputError('plan: changed or no longer proposed')
    if actor==p['proposed_by']:raise InputError('approval: self approval prohibited')
    p['approval']={'actor':actor,'at':instant(at).isoformat(),'digest':pid,'approved':approved}
    p['status']='approved' if approved else 'declined'
    audit(state,'plan_approved' if approved else 'plan_declined',at,plan=pid,actor=actor,digest=pid)


def publish(state, provider, pid, at, permission):
    check_state(state)
    p=state['plans'][pid]
    if p['status']=='pr_open':return p
    if p['status'] not in ('approved','failed'):raise InputError('plan: approved plan required')
    a=p['approval'];permission(a['actor'],'approve')  # Recheck approver's current membership.
    c=p['content']
    if a['digest']!=pid or fingerprint(c)!=pid:
        p['status']='stale';audit(state,'plan_stale',at,plan=pid,reason='digest changed');return p
    if getattr(provider,'configuration_digest',state.get('integration_version','legacy'))!=c.get('integration_version','legacy') or provider.head()!=c['base_commit'] or fingerprint(state['policy'])!=c['policy_version']:
        p['status']='stale';audit(state,'plan_stale',at,plan=pid);return p
    source=provider.read(c['base_commit'],c['file'])
    updated,diff=patch_hsts(source,c['file'],c['expected']['minimum_seconds'],state,c['base_commit'])
    if diff!=c['diff'] or digest(source.encode())!=c['before_sha256'] or digest(updated.encode())!=c['after_sha256']:
        p['status']='stale';audit(state,'plan_stale',at,plan=pid);return p
    try:
        p['pr']=provider.open_pr(p,updated)
        if provider.head()!=c['base_commit']:
            p['status']='stale';audit(state,'plan_stale',at,plan=pid,pr=p['pr'],reason='base moved during provider operation; fresh review required');return p
        p['status']='pr_open';audit(state,'pull_request_opened',at,plan=pid,pr=p['pr'])
    except Exception:  # noqa: BLE001 -- Trust boundary: arbitrary provider failures are sanitized and fail closed.
        p['status']='failed';audit(state,'plan_failed',at,plan=pid,reason='provider write failed; reconcile deterministic branch before replanning')
    return p


def verify(state, provider, pid, event_id, at):
    check_state(state)
    p=state['plans'][pid]
    if p['status'] not in ('pr_open','verification_failed','verified'):raise InputError('plan: pull request required')
    merged=provider.merged(p['pr'])
    if not merged:return False
    if p['status']=='verified':return True
    prior=p['verification_events'].get(event_id)
    if prior:
        if prior!=merged:raise InputError('verification event: conflicting delivery')
        return p['status']=='verified'
    # The provider's actual merged SHA is authoritative, never a webhook-supplied revision.
    observation=collect(provider,state,merged,at,p['content']['policy'])
    state['runs'].append(observation)
    p['verification_events'][event_id]=merged
    e=observation['run']['evidence'][CONTROL]
    passed=observation['decision']=='pass' and e['status']=='complete' and e['commit']==merged and e['scope']==p['content']['scope'] and observation['collector']==p['content']['collector'] and e['repository']==state['repository']
    finding=next(f for f in state['findings'] if f['id']==p['content']['finding'])
    if fingerprint(state['policy'])!=p['content']['policy_version']:
        p['verification']=observation;p['status']='stale'
        finding['reason']='policy changed since approved plan; fresh plan and verification required'
        audit(state,'verification_stale_policy',at,plan=pid,revision=merged,decision=observation['decision'])
        return False
    p['status']='verified' if passed else 'verification_failed'
    p['verification']=observation
    if passed:
        finding['status']='closed';finding['closed_by_verification']=observation['run']['run_id']
    else:finding['reason']=observation['collection_error'] or 'merged revision did not pass original control'
    audit(state,'verification_passed' if passed else 'verification_failed',at,plan=pid,revision=merged,decision=observation['decision'],collection_error=observation['collection_error'])
    return passed
