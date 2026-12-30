"""PostgreSQL schedule locking and immutable observations/timeline, using existing history."""
import uuid

from psycopg.types.json import Jsonb

from .audit import record as audit_event
from .core import InputError
from .history import ingest


def save(conn,repo,environment,state):
    org=conn.execute('SELECT a.org_id FROM repositories r JOIN applications a ON a.id=r.app_id WHERE r.id=%s',(repo,)).fetchone()[0]
    # Callers hold the schedule row lock for the entire transition, including provider writes.
    for observation in state['runs']:
        run=observation['run'];rid=run['run_id']
        prior=conn.execute('SELECT body FROM posture_observations WHERE repo_id=%s AND environment=%s AND run_id=%s',(repo,environment,rid)).fetchone()
        if prior:
            if prior[0]!=observation:raise InputError('immutable observation conflict')
            continue
        internal=str(uuid.uuid5(uuid.NAMESPACE_URL,str(repo)+':'+environment+':'+rid))
        from . import saas
        from .core import canonical

        saas.ensure(conn,org)
        saas.consume(conn,org,"evaluations","evaluation.completed:"+internal)
        saas.storage(conn,org,"run:"+internal,canonical(dict(run,run_id=internal)))
        ingest(conn,dict(run,run_id=internal))
        conn.execute('INSERT INTO hosted_runs VALUES (%s,%s,%s)',(repo,'scheduled-'+rid,internal))
        conn.execute('INSERT INTO posture_observations VALUES (%s,%s,%s,%s)',(repo,environment,rid,Jsonb(observation)))
        for name,value in [('appsec_evaluation_seconds_sum',observation.get('duration_seconds',0)),('appsec_evaluation_seconds_count',1)]:
            conn.execute('INSERT INTO operation_counters VALUES (%s,%s) ON CONFLICT (name) DO UPDATE SET value=operation_counters.value+EXCLUDED.value',(name,value))
    for event in state['timeline']:
        prior=conn.execute('SELECT body FROM posture_timeline WHERE repo_id=%s AND environment=%s AND sequence=%s',(repo,environment,event['sequence'])).fetchone()
        if prior and prior[0]!=event:raise InputError('immutable timeline conflict')
        if not prior:
            conn.execute('INSERT INTO posture_timeline VALUES (%s,%s,%s,%s)',(repo,environment,event['sequence'],Jsonb(event)))
            audit_event(conn,org,event.get('actor','service:posture'),'posture.'+event['event'],repo,environment=environment,sequence=event['sequence'],decision=event.get('decision','unknown'),digest=event.get('digest',event.get('plan','')))

    # Immutable tables retain the full history. Classification only needs the latest observation.
    for plan in state['plans'].values():
        plan['verification_events']=dict(list(plan.get('verification_events',{}).items())[-1000:])
    state['runs']=state['runs'][-2:]
    state['timeline']=state['timeline'][-200:]
    state['events']=dict(list(state['events'].items())[-5000:])
    conn.execute('UPDATE posture_schedules SET state=%s,updated_at=now() WHERE repo_id=%s AND environment=%s',(Jsonb(state),repo,environment))
