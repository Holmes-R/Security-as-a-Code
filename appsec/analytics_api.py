"""Organization and application authorized analytics and immutable report snapshots."""
import csv
import io
import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .administration_api import Connection, User, access, identifier
from .analytics import DEFINITIONS, instant, ratio, summarize
from .audit import record

router=APIRouter(prefix='/api/v1/orgs/{org}/analytics')


class Filters(BaseModel):
    model_config=ConfigDict(extra='forbid')
    start:datetime
    end:datetime
    period:Literal['day','week','month']='day'
    application:str|None=None
    repository:str|None=None
    team:str|None=None
    environment:str|None=None
    policy:str|None=None
    category:Literal['secrets','application']|None=None
    framework:str|None=None

    @model_validator(mode='after')
    def valid_window(self):
        if self.start.tzinfo is None or self.end.tzinfo is None or not self.start<self.end or self.end-self.start>timedelta(days=366):raise ValueError('timezone-aware range of at most 366 days required')
        for value in (self.application,self.repository,self.framework):
            if value:identifier(value)
        return self


def scope(conn,user,org):
    org=identifier(org);access(conn,user,org)
    return org


def collect(conn,user,org,filters):
    from .hosted import repository
    scope(conn,user,org)
    candidates=conn.execute('''SELECT a.id,a.name,r.id,r.identity,EXISTS(SELECT 1 FROM posture_schedules s WHERE s.application_id=a.id)
      FROM applications a LEFT JOIN repositories r ON r.app_id=a.id LEFT JOIN analytics_application_labels l ON l.application_id=a.id
      WHERE a.org_id=%s AND (%s::uuid IS NULL OR a.id=%s::uuid) AND (%s::uuid IS NULL OR r.id=%s::uuid)
      AND (%s::text IS NULL OR l.team=%s) AND (%s::text IS NULL OR l.environment=%s)
      AND (%s::uuid IS NULL OR EXISTS(SELECT 1 FROM compliance_mappings m JOIN compliance_requirements q ON q.id=m.requirement_id WHERE m.application_id=a.id AND q.framework_id=%s::uuid))
      ORDER BY a.id,r.id LIMIT 10001''',(org,filters.application,filters.application,filters.repository,filters.repository,filters.team,filters.team,filters.environment,filters.environment,filters.framework,filters.framework)).fetchall()
    if len(candidates)>10000:raise HTTPException(422,'narrow filters: maximum 10000 applications')
    apps={};repos=[]
    for aid,name,rid,_identity,assigned in candidates:
        if rid:
            try:repository(conn,user,str(rid))
            except HTTPException:continue
            repos.append(rid)
        if not rid:
            role=access(conn,user,org)
            restriction=conn.execute('SELECT permissions FROM application_restrictions WHERE app_id=%s AND subject=%s',(aid,user)).fetchone()
            if role not in ('admin','organization_admin','platform_admin') and restriction and 'read' not in restriction[0]:continue
        apps[str(aid)]={'id':str(aid),'name':name,'assigned':assigned}
    runs=[]
    if repos:
        rows=conn.execute('''SELECT a.id,h.repo_id,h.external_id,s.evaluated_at,r.body FROM hosted_run_summaries s
          JOIN hosted_runs h ON h.repo_id=s.repo_id AND h.external_id=s.external_id JOIN appsec_runs r ON r.id=h.history_id
          JOIN repositories repo ON repo.id=h.repo_id JOIN applications a ON a.id=repo.app_id
          WHERE h.repo_id=ANY(%s) AND s.evaluated_at>=%s AND s.evaluated_at<%s ORDER BY s.evaluated_at LIMIT 100001''',(repos,filters.start-(filters.end-filters.start),filters.end)).fetchall()
        if len(rows)>100000:raise HTTPException(422,'narrow filters: maximum 100000 runs')
        for aid,rid,external,at,body in rows:
            if filters.policy and body['effective']['policy']['application']!=filters.policy:continue
            results=[x for x in body['decision']['results'] if filters.category is None or ('secrets' if x['control_id'].startswith('secrets.') else 'application')==filters.category]
            runs.append({'application_id':str(aid),'repository_id':str(rid),'id':external,'at':at.isoformat(),'gate':body['decision']['gate'],'results':results,'href':f'/api/v1/repositories/{rid}/runs/{external}'})
    current=summarize(list(apps.values()),runs,filters.start,filters.end,filters.period)
    previous=summarize(list(apps.values()),runs,filters.start-(filters.end-filters.start),filters.start,filters.period)
    current['changes']={k:(v['value']-previous['metrics'][k]['value'] if v['value'] is not None and previous['metrics'][k]['value'] is not None else None) for k,v in current['metrics'].items()}
    for name in ('total_applications','applications_with_active_policies','policy_adoption_rate'):
        current['changes'][name]=None
    current['applications']=list(apps.values());current['filters']=filters.model_dump(mode='json');current['generated_at']=datetime.now(UTC).isoformat()
    def metric(name,n,d=None):current['metrics'][name]={'value':ratio(n,d) if d is not None else n,'numerator':n,'denominator':d}
    if repos:
        exceptions=conn.execute("SELECT id,body,status FROM exception_reviews WHERE repo_id=ANY(%s)",(repos,)).fetchall()
        active=sum(status=='approved' and instant(body['expires_at'])>filters.end for _,body,status in exceptions)
        expired=sum(status=='approved' and instant(body['expires_at'])<=filters.end for _,body,status in exceptions)
        metric('active_exceptions',active);metric('expired_exceptions',expired)
        current['exceptions']=[{'id':str(i),'status':s,'expires_at':b['expires_at']} for i,b,s in exceptions]
        states=conn.execute('SELECT repo_id,environment,state FROM posture_schedules WHERE repo_id=ANY(%s)',(repos,)).fetchall()
        findings=[dict(f,repository_id=str(rid),environment=env) for rid,env,state in states for f in state.get('findings',[])]
        current['findings']=findings;metric('open_findings',sum(f.get('status')=='open' for f in findings))
        jobs=conn.execute("SELECT status,count(*) FROM reliable_jobs WHERE repo_id=ANY(%s) AND created_at>=%s AND created_at<%s GROUP BY status",(repos,filters.start,filters.end)).fetchall()
        jobs=dict(jobs);metric('job_failure_rate',jobs.get('dead',0),jobs.get('dead',0)+jobs.get('succeeded',0))
        durations=conn.execute("SELECT avg((body->>'duration_seconds')::float),count(body->>'duration_seconds') FROM posture_observations WHERE repo_id=ANY(%s) AND (body->'run'->>'evaluated_at')::timestamptz>=%s AND (body->'run'->>'evaluated_at')::timestamptz<%s",(repos,filters.start,filters.end)).fetchone()
        current['metrics']['evaluation_duration']={'value':durations[0],'numerator':None,'denominator':durations[1]}
        current['jobs']=jobs
        timeline=conn.execute('SELECT repo_id,environment,body FROM posture_timeline WHERE repo_id=ANY(%s) ORDER BY repo_id,environment,sequence',(repos,)).fetchall()
        events=[dict(body,repository_id=str(rid),environment=env) for rid,env,body in timeline if filters.start<=instant(body['at'])<filters.end]
        current['timeline']=events
        verified=[e for e in events if e['event'] in ('verification_passed','verification_failed')]
        metric('verified_remediation_success_rate',sum(e['event']=='verification_passed' for e in verified),len(verified))
        durations_to_close=[]
        for rid,env,state in states:
            for finding in state.get('findings',[]):
                if finding.get('status')!='closed' or not finding.get('closed_by_verification'):continue
                times=conn.execute("SELECT run_id,(body->'run'->>'evaluated_at')::timestamptz FROM posture_observations WHERE repo_id=%s AND environment=%s AND run_id=ANY(%s)",(rid,env,[finding['first_run'],finding['closed_by_verification']])).fetchall()
                times=dict(times)
                if len(times)==2 and filters.start<=times[finding['closed_by_verification']]<filters.end:
                    durations_to_close.append((times[finding['closed_by_verification']]-times[finding['first_run']]).total_seconds())
        metric('mean_time_to_remediation',sum(durations_to_close),len(durations_to_close))
        metric('drift_frequency',sum(e.get('drift')=='observed_configuration_change' for e in events),(filters.end-filters.start).total_seconds()/86400)
        current['approval_queue']=[{'repository_id':str(rid),'environment':env,'plan':pid,'status':plan['status']} for rid,env,state in states for pid,plan in state.get('plans',{}).items() if plan['status']=='proposed']

    if apps:
        evidence=conn.execute("SELECT id,status,expires_at FROM compliance_evidence WHERE application_id=ANY(%s) AND org_id=%s",([uuid.UUID(x) for x in apps],org)).fetchall()
        approved=[r for r in evidence if r[1]=='approved'];metric('evidence_freshness',sum(r[2]>filters.end for r in approved),len(approved))
        current['evidence']=[{'id':str(r[0]),'status':r[1],'expires_at':r[2].isoformat(),'href':f'/api/v1/orgs/{org}/compliance/evidence/{r[0]}'} for r in evidence]
        assessments=conn.execute('SELECT DISTINCT ON(requirement_id,application_id) id,outcome FROM compliance_assessments WHERE org_id=%s AND application_id=ANY(%s) AND assessed_at<%s ORDER BY requirement_id,application_id,assessed_at DESC,id DESC',(org,[uuid.UUID(x) for x in apps],filters.end)).fetchall()
        metric('compliance_coverage',sum(r[1]=='satisfied' for r in assessments),sum(r[1]!='not_applicable' for r in assessments))
        current['assessments']=[{'id':str(r[0]),'outcome':r[1]} for r in assessments]
    current['support']={name:('runs' if name.startswith('control_') or name in ('unknown_control_rate','evidence_coverage') else 'applications' if name in ('total_applications','applications_with_active_policies','policy_adoption_rate') else 'exceptions' if 'exceptions' in name else 'evidence' if name=='evidence_freshness' else 'assessments' if name=='compliance_coverage' else 'findings' if name=='open_findings' else 'jobs' if name=='job_failure_rate' else 'timeline' if name in ('verified_remediation_success_rate','drift_frequency','mean_time_to_remediation') else 'unavailable') for name in DEFINITIONS}
    return current


@router.post('/preview')
def preview(org:str,body:Filters,*,user:User,conn:Connection):return collect(conn,user,scope(conn,user,org),body)


class Template(BaseModel):
    model_config=ConfigDict(extra='forbid')
    name:str=Field(min_length=1,max_length=100)
    filters:Filters
    interval_hours:int|None=Field(default=None,ge=1,le=8760)


@router.post('/templates',status_code=201)
def create_template(org:str,body:Template,*,user:User,conn:Connection):
    org=scope(conn,user,org);access(conn,user,org,'manage');identity=str(uuid.uuid4())
    conn.execute('INSERT INTO analytics_templates(id,org_id,owner,name,filters,interval_hours,next_run) VALUES (%s,%s,%s,%s,%s,%s,%s)',(identity,org,user,body.name,Jsonb(body.filters.model_dump(mode='json')),body.interval_hours,datetime.now(UTC) if body.interval_hours else None))
    record(conn,org,user,'analytics.template_created',identity)
    return {'id':identity}


@router.get('/templates')
def templates(org:str,*,user:User,conn:Connection):
    org=scope(conn,user,org)
    return [{'id':str(r[0]),'name':r[1],'filters':r[2],'interval_hours':r[3]} for r in conn.execute('SELECT id,name,filters,interval_hours FROM analytics_templates WHERE org_id=%s AND owner=%s ORDER BY created_at DESC LIMIT 100',(org,user)).fetchall()]


@router.post('/reports',status_code=201)
def generate(org:str,body:Filters,*,user:User,conn:Connection):
    org=scope(conn,user,org);snapshot=collect(conn,user,org,body);identity=str(uuid.uuid4())
    conn.execute('INSERT INTO analytics_reports(id,org_id,owner,body) VALUES (%s,%s,%s,%s)',(identity,org,user,Jsonb(snapshot)))
    record(conn,org,user,'analytics.report_created',identity)
    return {'id':identity}


@router.get('/reports')
def history(org:str,offset:int=Query(0,ge=0,le=10000),*,user:User,conn:Connection):
    org=scope(conn,user,org)
    return [{'id':str(r[0]),'created_at':r[1].isoformat()} for r in conn.execute('SELECT id,created_at FROM analytics_reports WHERE org_id=%s AND owner=%s ORDER BY created_at DESC,id LIMIT 50 OFFSET %s',(org,user,offset)).fetchall()]


def export(snapshot,format):
    if format=='json':return snapshot
    rows=[{'metric':k,**{x:v.get(x) for x in ('value','numerator','denominator')}} for k,v in snapshot['metrics'].items()]
    if format=='csv':
        out=io.StringIO();writer=csv.DictWriter(out,fieldnames=['metric','value','numerator','denominator']);writer.writeheader();writer.writerows(rows)
        return Response(out.getvalue(),media_type='text/csv')
    if format=='pdf':
        from .compliance_report import pdf
        return Response(pdf('Analytics',[{'section':r['metric'],'id':str(r['value']),'status':f"{r['numerator']}/{r['denominator']}"} for r in rows]),media_type='application/pdf')
    raise HTTPException(422,'unsupported format')


@router.get('/reports/{report}')
def saved(org:str,report:str,format:Literal['json','csv','pdf']='json',*,user:User,conn:Connection):
    org=scope(conn,user,org)
    row=conn.execute('SELECT body FROM analytics_reports WHERE id=%s AND org_id=%s AND owner=%s',(identifier(report),org,user)).fetchone()
    if not row:raise HTTPException(404,'report unavailable')
    # Recheck current resource rights before returning a historical snapshot.
    from .hosted import repository
    for run in row[0]['runs']:repository(conn,user,run['repository_id'])
    role=access(conn,user,org)
    if role not in ('admin','organization_admin','platform_admin'):
        for item in row[0]['applications']:
            restriction=conn.execute('SELECT permissions FROM application_restrictions WHERE app_id=%s AND subject=%s',(item['id'],user)).fetchone()
            if restriction and 'read' not in restriction[0]:raise HTTPException(403,'report contains a restricted application')
    return export(row[0],format)


def due_reports(conn):
    rows=conn.execute('SELECT id,org_id,owner,filters,interval_hours,next_run FROM analytics_templates WHERE next_run<=now() ORDER BY next_run FOR UPDATE SKIP LOCKED LIMIT 10').fetchall()
    for identity,org,owner,filters,hours,slot in rows:
        try:
            with conn.transaction():
                duration=instant(filters['end'])-instant(filters['start']);filters=dict(filters,start=(slot-duration).isoformat(),end=slot.isoformat())
                snapshot=collect(conn,owner,str(org),Filters(**filters))
                saved=conn.execute('INSERT INTO analytics_reports(id,org_id,owner,template_id,scheduled_for,body) VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT(template_id,scheduled_for) DO NOTHING RETURNING id',(str(uuid.uuid4()),org,owner,identity,slot,Jsonb(snapshot))).fetchone()
                if saved:record(conn,org,owner,'analytics.report_created',str(saved[0]))
                conn.execute('UPDATE analytics_templates SET next_run=%s WHERE id=%s',(slot+timedelta(hours=hours),identity))
        except HTTPException:
            conn.execute('UPDATE analytics_templates SET next_run=NULL WHERE id=%s',(identity,))
            record(conn,org,'service:reports','analytics.schedule_blocked',str(identity),outcome='blocked')


class Labels(BaseModel):
    model_config=ConfigDict(extra='forbid')
    team:str=Field(max_length=100)
    environment:str=Field(max_length=100)


@router.put('/applications/{application}/labels')
def label_application(org:str,application:str,body:Labels,*,user:User,conn:Connection):
    org=scope(conn,user,org);access(conn,user,org,'manage');application=identifier(application)
    if not conn.execute('SELECT 1 FROM applications WHERE id=%s AND org_id=%s',(application,org)).fetchone():raise HTTPException(404,'application unavailable')
    conn.execute('INSERT INTO analytics_application_labels VALUES (%s,%s,%s) ON CONFLICT(application_id) DO UPDATE SET team=EXCLUDED.team,environment=EXCLUDED.environment',(application,body.team,body.environment))
    record(conn,org,user,'analytics.labels_changed',application)
    return body
