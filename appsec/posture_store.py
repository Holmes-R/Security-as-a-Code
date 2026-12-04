"""PostgreSQL schedule locking and immutable observations/timeline, using existing history."""
import uuid
from psycopg.types.json import Jsonb
from .core import InputError
from .history import ingest


def save(conn,repo,environment,state):
    # Callers hold the schedule row lock for the entire transition, including provider writes.
    conn.execute('UPDATE posture_schedules SET state=%s,updated_at=now() WHERE repo_id=%s AND environment=%s',(Jsonb(state),repo,environment))
    for observation in state['runs']:
        run=observation['run'];rid=run['run_id']
        prior=conn.execute('SELECT body FROM posture_observations WHERE repo_id=%s AND environment=%s AND run_id=%s',(repo,environment,rid)).fetchone()
        if prior:
            if prior[0]!=observation:raise InputError('immutable observation conflict')
            continue
        internal=str(uuid.uuid5(uuid.NAMESPACE_URL,str(repo)+':'+environment+':'+rid))
        ingest(conn,dict(run,run_id=internal))
        conn.execute('INSERT INTO hosted_runs VALUES (%s,%s,%s)',(repo,'scheduled-'+rid,internal))
        conn.execute('INSERT INTO posture_observations VALUES (%s,%s,%s,%s)',(repo,environment,rid,Jsonb(observation)))
    for event in state['timeline']:
        prior=conn.execute('SELECT body FROM posture_timeline WHERE repo_id=%s AND environment=%s AND sequence=%s',(repo,environment,event['sequence'])).fetchone()
        if prior and prior[0]!=event:raise InputError('immutable timeline conflict')
        if not prior:conn.execute('INSERT INTO posture_timeline VALUES (%s,%s,%s,%s)',(repo,environment,event['sequence'],Jsonb(event)))
