"""Metric definitions and deterministic, timestamp-explicit analytics."""
from collections import defaultdict
from datetime import UTC, datetime, timedelta

DEFINITIONS={
 'total_applications':'Distinct authorized applications in current inventory.',
 'applications_with_active_policies':'Applications with a configured posture schedule (current assignment proxy).',
 'policy_adoption_rate':'Assigned applications / authorized applications; null for empty inventory.',
 'control_pass_rate':'Pass control results / all evaluated control results in [start,end).',
 'control_failure_rate':'Fail control results / all evaluated control results in [start,end).',
 'unknown_control_rate':'Unknown control results / all evaluated control results in [start,end).',
 'evidence_coverage':'Results with an available evidence reference / all evaluated results.',
 'evidence_freshness':'Approved compliance evidence with expiry > as_of / approved compliance evidence.',
 'open_findings':'Current findings whose status is open; not reconstructed historical inventory.',
 'active_exceptions':'Approved exception records with expiry > as_of.',
 'expired_exceptions':'Approved exception records with expiry <= as_of.',
 'mean_time_to_remediation':'Mean elapsed seconds from finding opened to verified closure; unavailable without paired timestamps.',
 'verified_remediation_success_rate':'Passing verification events / all completed verification events.',
 'drift_frequency':'Observed configuration change events / calendar days in selected interval.',
 'compliance_coverage':'Latest satisfied assessments / latest applicable requirement/application assessments; not unassessed requirement coverage.',
 'evaluation_duration':'Mean recorded scheduled collector/evaluator duration; excludes unmeasured CI runs.',
 'job_failure_rate':'Dead jobs / terminal jobs (succeeded or dead); cancelled and pending excluded.'
}


def instant(value):
    if isinstance(value,datetime):return value
    return datetime.fromisoformat(value)


def ratio(n,d):return None if not d else n/d


def bucket(at,period):
    at=instant(at).astimezone(UTC)
    if period=='week':at-=timedelta(days=at.weekday())
    if period=='month':at=at.replace(day=1)
    return at.date().isoformat()


def summarize(applications,runs,start,end,period='day'):
    selected=[r for r in runs if start<=instant(r['at'])<end]
    counts=defaultdict(int);trend=defaultdict(lambda:defaultdict(int));matrix=defaultdict(lambda:defaultdict(int));available=0
    for run in selected:
        for result in run['results']:
            decision=result['decision'];counts[decision]+=1;trend[bucket(run['at'],period)][decision]+=1
            matrix[(run['application_id'],result['control_id'])][decision]+=1
            available+=result.get('evidence_ref') not in (None,'unavailable')
    total=sum(counts.values());assigned=sum(bool(a['assigned']) for a in applications)
    metrics={
      'total_applications':{'value':len(applications),'numerator':len(applications),'denominator':None},
      'applications_with_active_policies':{'value':assigned,'numerator':assigned,'denominator':None},
      'policy_adoption_rate':{'value':ratio(assigned,len(applications)),'numerator':assigned,'denominator':len(applications)},
      'evidence_coverage':{'value':ratio(available,total),'numerator':available,'denominator':total},
    }
    for name,key in [('control_pass_rate','pass'),('control_failure_rate','fail'),('unknown_control_rate','unknown')]:
        metrics[name]={'value':ratio(counts[key],total),'numerator':counts[key],'denominator':total}
    for name in DEFINITIONS:
        metrics.setdefault(name,{'value':None,'numerator':None,'denominator':None,'unavailable':'No compatible observations'})
    return {'metrics':metrics,'trends':[{'period':key,**dict(value)} for key,value in sorted(trend.items())],
            'matrix':[{'application_id':key[0],'control_id':key[1],**dict(value)} for key,value in sorted(matrix.items())],
            'runs':selected,'definitions':DEFINITIONS,'window':{'start':start.isoformat(),'end':end.isoformat(),'interval':'[start,end)'},'period':period}
