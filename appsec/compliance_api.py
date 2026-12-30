"""Tenant-scoped compliance governance; all writes share the request transaction."""
import csv
import io
import os
import uuid
from datetime import datetime

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

from .administration_api import Connection, User, access, identifier
from .audit import record
from .compliance import (
    REFERENCES,
    AssessmentInput,
    EvidenceInput,
    Framework,
    Mapping,
    Requirement,
    coverage,
    digest,
    outcome,
    utcnow,
)
from .compliance_storage import LocalObjects

router=APIRouter(prefix='/api/v1/orgs/{org}/compliance')


def authorized(conn,user,org,permission='read',application=None):
    org=identifier(org)
    try:access(conn,user,org,permission)
    except HTTPException:
        if permission!='read':raise
        row=conn.execute('SELECT application_id FROM compliance_auditors WHERE org_id=%s AND subject=%s AND expires_at>now()',(org,user)).fetchone()
        if not row or (row[0] and str(row[0])!=application):raise
    return org


def owned(conn,table,identity,org):
    row=conn.execute(f'SELECT id FROM {table} WHERE id=%s AND org_id=%s',(identifier(identity),org)).fetchone()
    if not row:raise HTTPException(404,'resource unavailable')
    return identity


def application(conn,org,identity):return owned(conn,'applications',identity,org)


def objects():
    root=os.environ.get('APPSEC_EVIDENCE_DIRECTORY','/tmp/appsec-evidence')
    return LocalObjects(root)


def snapshot(conn,org,requirement,app,at):
    rows=conn.execute('SELECT id,control_id,coverage,justification FROM compliance_mappings WHERE org_id=%s AND requirement_id=%s AND application_id=%s ORDER BY control_id',(org,requirement,app)).fetchall()
    technical=[]
    for mapping_id,cid,kind,justification in rows:
        run=conn.execute('SELECT r.body FROM hosted_runs h JOIN repositories repo ON repo.id=h.repo_id JOIN appsec_runs r ON r.id=h.history_id WHERE repo.app_id=%s ORDER BY (r.body->>\'evaluated_at\') DESC LIMIT 1',(app,)).fetchone()
        result=next((x for x in run[0]['decision']['results'] if x['control_id']==cid),None) if run else None
        technical.append({'mapping_id':str(mapping_id),'control_id':cid,'coverage':kind,'justification':justification,'run_id':run[0]['run_id'] if run else None,'decision':result['decision'] if result else 'unknown','evidence_ref':result['evidence_ref'] if result else 'unavailable'})
    return technical


def evidence_rows(conn,org,ids,app,at):
    result=[]
    for item in ids:
        row=conn.execute('SELECT id,status,expires_at,object_digest,run_id FROM compliance_evidence WHERE id=%s AND org_id=%s AND application_id=%s',(identifier(item),org,app)).fetchone()
        if not row:raise HTTPException(422,'evidence unavailable for application')
        result.append({'id':str(row[0]),'status':row[1],'expires_at':row[2],'digest':row[3],'run_id':row[4]})
    return result


@router.get('/registry')
def registry(org:str,*,user:User,conn:Connection):
    authorized(conn,user,org)
    return [{'framework':key,'publisher':value[0],'edition':value[1],'reference_url':value[2],'content':'reference metadata only'} for key,value in REFERENCES.items()]


@router.post('/frameworks',status_code=201)
def add_framework(org:str,body:Framework,*,user:User,conn:Connection):
    org=authorized(conn,user,org,'manage');identity=str(uuid.uuid4())
    conn.execute('INSERT INTO compliance_frameworks(id,org_id,framework_key,edition,body) VALUES (%s,%s,%s,%s,%s)',(identity,org,body.key,body.edition,Jsonb(body.model_dump())))
    record(conn,org,user,'compliance.framework_created',identity)
    return {'id':identity}


@router.get('/frameworks')
def frameworks(org:str,limit:int=Query(50,ge=1,le=200),offset:int=Query(0,ge=0,le=10000),*,user:User,conn:Connection):
    org=authorized(conn,user,org)
    rows=conn.execute('SELECT id,body FROM compliance_frameworks WHERE org_id=%s ORDER BY framework_key,edition LIMIT %s OFFSET %s',(org,limit,offset)).fetchall()
    return [{'id':str(r[0]),**r[1]} for r in rows]


@router.post('/frameworks/{framework}/requirements',status_code=201)
def add_requirement(org:str,framework:str,body:Requirement,*,user:User,conn:Connection):
    org=authorized(conn,user,org,'manage');owned(conn,'compliance_frameworks',framework,org)
    identity=str(uuid.uuid4())
    conn.execute('INSERT INTO compliance_requirements(id,org_id,framework_id,domain,reference,body) VALUES (%s,%s,%s,%s,%s,%s)',(identity,org,framework,body.domain,body.reference,Jsonb(body.model_dump())))
    record(conn,org,user,'compliance.requirement_created',identity)
    return {'id':identity}


@router.get('/frameworks/{framework}')
def framework_detail(org:str,framework:str,*,user:User,conn:Connection):
    org=authorized(conn,user,org);owned(conn,'compliance_frameworks',framework,org)
    row=conn.execute('SELECT body FROM compliance_frameworks WHERE id=%s',(framework,)).fetchone()
    req=conn.execute('SELECT id,body FROM compliance_requirements WHERE org_id=%s AND framework_id=%s ORDER BY domain,reference LIMIT 500',(org,framework)).fetchall()
    return {'id':framework,'framework':row[0],'domains':sorted({r[1]['domain'] for r in req}),'requirements':[{'id':str(r[0]),**r[1]} for r in req]}


@router.post('/mappings',status_code=201)
def map_control(org:str,body:Mapping,*,user:User,conn:Connection):
    org=authorized(conn,user,org,'manage');owned(conn,'compliance_requirements',body.requirement_id,org);application(conn,org,body.application_id)
    if body.policy_id:owned(conn,'hosted_policies',body.policy_id,org)
    identity=str(uuid.uuid4())
    conn.execute('INSERT INTO compliance_mappings(id,org_id,requirement_id,application_id,control_id,policy_id,coverage,justification,owner,review_due) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(identity,org,body.requirement_id,body.application_id,body.control_id,body.policy_id,body.coverage,body.justification,body.owner,body.review_due))
    record(conn,org,user,'compliance.mapping_created',identity,control=body.control_id)
    return {'id':identity}


@router.get('/mappings')
def mappings(org:str,application_id:str|None=None,limit:int=Query(100,ge=1,le=200),offset:int=Query(0,ge=0,le=10000),*,user:User,conn:Connection):
    org=authorized(conn,user,org,application=application_id)
    if application_id:application(conn,org,application_id)
    rows=conn.execute('SELECT id,requirement_id,application_id,control_id,policy_id,coverage,justification,owner,review_due FROM compliance_mappings WHERE org_id=%s AND (%s::uuid IS NULL OR application_id=%s::uuid) ORDER BY id LIMIT %s OFFSET %s',(org,application_id,application_id,limit,offset)).fetchall()
    return [dict(zip(['id','requirement_id','application_id','control_id','policy_id','coverage','justification','owner','review_due'],[str(v) if isinstance(v,uuid.UUID) else v.isoformat() if isinstance(v,datetime) else v for v in r],strict=True)) for r in rows]


@router.post('/evidence',status_code=201)
def submit(org:str,body:EvidenceInput,*,user:User,conn:Connection):
    org=authorized(conn,user,org,'request');application(conn,org,body.application_id)
    if body.kind=='automated':
        row=conn.execute('SELECT h.history_id,r.body FROM hosted_runs h JOIN repositories repo ON repo.id=h.repo_id JOIN appsec_runs r ON r.id=h.history_id WHERE repo.app_id=%s AND h.external_id=%s',(body.application_id,body.run_id)).fetchone()
        if not row or body.control_id not in row[1]['evidence']:raise HTTPException(422,'matching saved run unavailable')
    history_id=row[0] if body.kind=='automated' else None
    payload=body.content.encode() if body.content else None
    if payload and body.kind=='document' and not body.document_name:raise HTTPException(422,'document name required')
    from .saas import attachment, retention

    retention(conn,org,body.collected_at,body.retention_until)
    if payload:attachment(conn,org,payload)
    key=objects().put(org,payload) if payload else None
    identity=str(uuid.uuid4())
    conn.execute('INSERT INTO compliance_evidence(id,org_id,application_id,control_id,kind,title,owner,collected_at,expires_at,retention_until,object_digest,run_id,status,version) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,\'pending\',1)',(identity,org,body.application_id,body.control_id,body.kind,body.title,body.owner,body.collected_at,body.expires_at,body.retention_until,key,history_id))
    record(conn,org,user,'compliance.evidence_submitted',identity)
    return {'id':identity,'digest':key,'status':'pending'}


@router.get('/evidence')
def library(org:str,application_id:str|None=None,status:str|None=None,limit:int=Query(50,ge=1,le=200),offset:int=Query(0,ge=0,le=10000),*,user:User,conn:Connection):
    org=authorized(conn,user,org,application=application_id)
    if application_id:application(conn,org,application_id)
    role=conn.execute('SELECT role FROM memberships WHERE org_id=%s AND subject=%s',(org,user)).fetchone()
    if not role or role[0]=='auditor':status='approved'
    rows=conn.execute('SELECT id,application_id,control_id,kind,title,owner,collected_at,expires_at,retention_until,object_digest,run_id,status,version FROM compliance_evidence WHERE org_id=%s AND (%s::uuid IS NULL OR application_id=%s::uuid) AND (%s::text IS NULL OR status=%s) ORDER BY created_at DESC,id LIMIT %s OFFSET %s',(org,application_id,application_id,status,status,limit,offset)).fetchall()
    return [dict(zip(['id','application_id','control_id','kind','title','owner','collected_at','expires_at','retention_until','digest','run_id','status','version'],[str(v) if isinstance(v,uuid.UUID) else v.isoformat() if isinstance(v,datetime) else v for v in r],strict=True)) for r in rows]


@router.get('/evidence/{evidence}')
def detail(org:str,evidence:str,*,user:User,conn:Connection):
    org=identifier(org);owned(conn,'compliance_evidence',evidence,org)
    row=conn.execute('SELECT application_id,object_digest,status,run_id FROM compliance_evidence WHERE id=%s',(evidence,)).fetchone()
    authorized(conn,user,org,application=str(row[0]))
    role=conn.execute('SELECT role FROM memberships WHERE org_id=%s AND subject=%s',(org,user)).fetchone()
    if (not role or role[0]=='auditor') and row[2]!='approved':raise HTTPException(404,'approved evidence unavailable')
    reviews=conn.execute('SELECT actor,action,comment,created_at FROM compliance_reviews WHERE org_id=%s AND evidence_id=%s ORDER BY id',(org,evidence)).fetchall()
    return {'id':evidence,'application_id':str(row[0]),'digest':row[1],'status':row[2],'run_id':row[3],'integrity':'verified' if not row[1] or digest(objects().get(org,row[1]))==row[1] else 'invalid','reviews':[{'actor':r[0],'action':r[1],'comment':r[2],'at':r[3].isoformat()} for r in reviews]}


class Review(BaseModel):
    model_config=ConfigDict(extra='forbid',strict=True)
    approve:bool
    comment:str=Field(min_length=1,max_length=2000)


@router.post('/evidence/{evidence}/review')
def review(org:str,evidence:str,body:Review,*,user:User,conn:Connection):
    org=authorized(conn,user,org,'approve');owned(conn,'compliance_evidence',evidence,org)
    row=conn.execute('SELECT owner,status,object_digest FROM compliance_evidence WHERE id=%s FOR UPDATE',(evidence,)).fetchone()
    if row[0]==user:raise HTTPException(403,'self review prohibited')
    if row[1]!='pending':raise HTTPException(409,'already reviewed')
    if row[2]:objects().get(org,row[2])
    status='approved' if body.approve else 'rejected'
    conn.execute('UPDATE compliance_evidence SET status=%s WHERE id=%s',(status,evidence))
    conn.execute('INSERT INTO compliance_reviews(org_id,evidence_id,actor,action,comment) VALUES (%s,%s,%s,%s,%s)',(org,evidence,user,status,body.comment))
    record(conn,org,user,'compliance.evidence_reviewed',evidence,previous_ref='pending',new_ref=status)
    return {'status':status}


@router.post('/assessments',status_code=201)
def assess(org:str,body:AssessmentInput,*,user:User,conn:Connection):
    org=authorized(conn,user,org,'approve');owned(conn,'compliance_requirements',body.requirement_id,org);application(conn,org,body.application_id)
    at=utcnow();items=evidence_rows(conn,org,body.evidence_ids,body.application_id,at)
    if body.judgment=='not_applicable' and not body.comment.strip():raise HTTPException(422,'exclusion justification required')
    technical=snapshot(conn,org,body.requirement_id,body.application_id,at)
    result=outcome(body.judgment,items,at)
    identity=str(uuid.uuid4())
    conn.execute('INSERT INTO compliance_assessments(id,org_id,requirement_id,application_id,reviewer,judgment,outcome,comment,assessed_at,evidence_ids,technical) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(identity,org,body.requirement_id,body.application_id,user,body.judgment,result,body.comment,at,[uuid.UUID(value) for value in body.evidence_ids],Jsonb(technical)))
    record(conn,org,user,'compliance.assessed',identity,status=result)
    return {'id':identity,'judgment':body.judgment,'outcome':result,'technical':technical,'at':at.isoformat()}


@router.get('/assessments')
def assessments(org:str,application_id:str|None=None,limit:int=Query(100,ge=1,le=200),offset:int=Query(0,ge=0,le=10000),*,user:User,conn:Connection):
    org=authorized(conn,user,org,application=application_id)
    rows=conn.execute('SELECT id,requirement_id,application_id,reviewer,judgment,outcome,comment,assessed_at,evidence_ids,technical FROM compliance_assessments WHERE org_id=%s AND (%s::uuid IS NULL OR application_id=%s::uuid) ORDER BY assessed_at DESC,id LIMIT %s OFFSET %s',(org,application_id,application_id,limit,offset)).fetchall()
    return [{'id':str(r[0]),'requirement_id':str(r[1]),'application_id':str(r[2]),'reviewer':r[3],'judgment':r[4],'outcome':r[5],'comment':r[6],'at':r[7].isoformat(),'evidence_ids':[str(x) for x in r[8]],'technical':r[9]} for r in rows]


@router.get('/frameworks/{framework}/coverage')
def framework_coverage(org:str,framework:str,application_id:str,*,user:User,conn:Connection):
    org=authorized(conn,user,org,application=application_id);owned(conn,'compliance_frameworks',framework,org);application(conn,org,application_id)
    rows=conn.execute('SELECT id FROM compliance_requirements WHERE org_id=%s AND framework_id=%s ORDER BY id',(org,framework)).fetchall()
    results=[]
    for (req,) in rows:
        latest=conn.execute('SELECT outcome FROM compliance_assessments WHERE org_id=%s AND requirement_id=%s AND application_id=%s ORDER BY assessed_at DESC,id DESC LIMIT 1',(org,req,application_id)).fetchone()
        results.append({'requirement_id':str(req),'outcome':latest[0] if latest else 'unknown'})
    return {'requirements':results,'coverage':coverage(results)}


@router.get('/reports/{kind}')
def report(org:str,kind:str,application_id:str|None=None,format:str='json',*,user:User,conn:Connection):
    org=authorized(conn,user,org,application=application_id)
    if kind not in {'coverage','controls','inventory','gaps','exceptions','expiry','audit-package'} or format not in {'json','csv','pdf'}:raise HTTPException(422,'unsupported report')
    items={'evidence':library(org,application_id,None,200,0,user=user,conn=conn),'assessments':assessments(org,application_id,200,0,user=user,conn=conn),'mappings':mappings(org,application_id,200,0,user=user,conn=conn)}
    if kind=='coverage' and application_id:
        items['framework_coverage']=[framework_coverage(org,str(r[0]),application_id,user=user,conn=conn) for r in conn.execute('SELECT id FROM compliance_frameworks WHERE org_id=%s ORDER BY id LIMIT 100',(org,)).fetchall()]
    if kind=='exceptions':
        items={'exceptions':[{'id':str(r[0]),'status':r[1]} for r in conn.execute('SELECT x.id,x.status FROM exception_reviews x JOIN repositories repo ON repo.id=x.repo_id JOIN applications a ON a.id=repo.app_id WHERE a.org_id=%s AND (%s::uuid IS NULL OR a.id=%s::uuid) ORDER BY x.id LIMIT 500',(org,application_id,application_id)).fetchall()]}
    if kind=='gaps':items['assessments']=[r for r in items['assessments'] if r['outcome']!='satisfied']
    if kind=='expiry':items['evidence']=[r for r in items['evidence'] if r['expires_at']<=utcnow().isoformat()]
    report_body={'version':1,'kind':kind,'organization':org,'application':application_id,'generated_at':utcnow().isoformat(),'technical_evidence':items.get('evidence',[]),'manual_assessments':items.get('assessments',[]),'control_mappings':items.get('mappings',[]),'exceptions':items.get('exceptions',[]),'certification_status':'not_determined','framework_coverage':items.get('framework_coverage',[])}
    record(conn,org,user,'compliance.report_generated',str(uuid.uuid4()))
    if format=='json':return report_body
    lines=[{'section':section,'id':str(item.get('id','')),'status':str(item.get('outcome',item.get('status','')))} for section,values in items.items() for item in values if isinstance(item,dict)]
    if format=='csv':
        out=io.StringIO();writer=csv.DictWriter(out,fieldnames=['section','id','status']);writer.writeheader();writer.writerows(lines)
        return Response(out.getvalue(),media_type='text/csv',headers={'Content-Disposition':'attachment; filename="compliance.csv"'})
    from .compliance_report import pdf
    return Response(pdf(kind,lines),media_type='application/pdf',headers={'Content-Disposition':'attachment; filename="compliance.pdf"'})


class AuditorGrant(BaseModel):
    model_config=ConfigDict(extra='forbid',strict=True)
    subject:str=Field(min_length=1,max_length=200)
    application_id:str|None=None
    expires_at:datetime


@router.put('/auditors')
def grant_auditor(org:str,body:AuditorGrant,*,user:User,conn:Connection):
    org=authorized(conn,user,org,'members')
    if body.application_id:application(conn,org,body.application_id)
    if body.expires_at.tzinfo is None or body.expires_at<=utcnow():raise HTTPException(422,'future expiry required')
    conn.execute('INSERT INTO compliance_auditors(org_id,subject,application_id,expires_at) VALUES (%s,%s,%s,%s) ON CONFLICT(org_id,subject) DO UPDATE SET application_id=EXCLUDED.application_id,expires_at=EXCLUDED.expires_at',(org,body.subject,body.application_id,body.expires_at))
    record(conn,org,user,'compliance.auditor_granted',body.subject)
    return {'granted':True}


@router.delete('/auditors/{subject}')
def revoke_auditor(org:str,subject:str,*,user:User,conn:Connection):
    org=authorized(conn,user,org,'members')
    conn.execute('DELETE FROM compliance_auditors WHERE org_id=%s AND subject=%s',(org,subject))
    record(conn,org,user,'compliance.auditor_revoked',subject)
    return {'revoked':True}


class Renewal(BaseModel):
    model_config=ConfigDict(extra='forbid',strict=True)
    comment:str=Field(min_length=1,max_length=2000)
    review_due:datetime


@router.post('/evidence/{evidence}/renewal')
def renewal(org:str,evidence:str,body:Renewal,*,user:User,conn:Connection):
    org=authorized(conn,user,org,'request');owned(conn,'compliance_evidence',evidence,org)
    if body.review_due.tzinfo is None:raise HTTPException(422,'timezone required')
    conn.execute('UPDATE compliance_evidence SET review_due=%s WHERE id=%s',(body.review_due,evidence))
    conn.execute("INSERT INTO compliance_reviews(org_id,evidence_id,actor,action,comment) VALUES (%s,%s,%s,'renewal_requested',%s)",(org,evidence,user,body.comment))
    record(conn,org,user,'compliance.renewal_requested',evidence)
    return {'requested':True}


@router.get('/overview')
def overview(org:str,application_id:str|None=None,*,user:User,conn:Connection):
    org=authorized(conn,user,org,application=application_id)
    frameworks=conn.execute('SELECT id,body FROM compliance_frameworks WHERE org_id=%s ORDER BY framework_key LIMIT 100',(org,)).fetchall()
    return {'frameworks':[{'id':str(r[0]),**r[1]} for r in frameworks], 'evidence':library(org,application_id,None,200,0,user=user,conn=conn),'assessments':assessments(org,application_id,200,0,user=user,conn=conn),'mappings':mappings(org,application_id,200,0,user=user,conn=conn)}


@router.post('/evidence/{evidence}/renew',status_code=201)
def renew(org:str,evidence:str,body:EvidenceInput,*,user:User,conn:Connection):
    org=authorized(conn,user,org,'request');owned(conn,'compliance_evidence',evidence,org)
    old=conn.execute('SELECT application_id,control_id,version FROM compliance_evidence WHERE id=%s FOR UPDATE',(evidence,)).fetchone()
    if str(old[0])!=body.application_id or old[1]!=body.control_id:raise HTTPException(422,'evidence identity mismatch')
    if body.kind=='automated':
        row=conn.execute('SELECT 1 FROM hosted_runs h JOIN repositories r ON r.id=h.repo_id WHERE r.app_id=%s AND h.external_id=%s',(body.application_id,body.run_id)).fetchone()
        if not row:raise HTTPException(422,'saved run unavailable')
    from .saas import attachment, retention

    retention(conn,org,body.collected_at,body.retention_until)
    if body.content:attachment(conn,org,body.content.encode())
    key=objects().put(org,body.content.encode()) if body.content else None
    identity=str(uuid.uuid4())
    conn.execute("INSERT INTO compliance_evidence(id,org_id,application_id,control_id,kind,title,owner,collected_at,expires_at,retention_until,object_digest,run_id,status,version,previous_id) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'pending',%s,%s)",(identity,org,body.application_id,body.control_id,body.kind,body.title,body.owner,body.collected_at,body.expires_at,body.retention_until,key,body.run_id,old[2]+1,evidence))
    record(conn,org,user,'compliance.evidence_renewed',identity,previous_ref=evidence)
    return {'id':identity,'version':old[2]+1,'status':'pending'}


@router.get('/evidence/{evidence}/versions')
def versions(org:str,evidence:str,*,user:User,conn:Connection):
    org=identifier(org);owned(conn,'compliance_evidence',evidence,org)
    app=conn.execute('SELECT application_id FROM compliance_evidence WHERE id=%s',(evidence,)).fetchone()[0]
    authorized(conn,user,org,application=str(app))
    rows=conn.execute('SELECT id,version,status,previous_id,object_digest,expires_at FROM compliance_evidence WHERE org_id=%s AND (id=%s OR previous_id=%s) ORDER BY version LIMIT 100',(org,evidence,evidence)).fetchall()
    return [{'id':str(r[0]),'version':r[1],'status':r[2],'previous_id':str(r[3]) if r[3] else None,'digest':r[4],'expires_at':r[5].isoformat()} for r in rows]
