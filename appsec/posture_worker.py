"""Run `python -m appsec.posture_worker` under a supervisor; no external messages are sent."""
from datetime import datetime, timezone
import logging
import os
import time
from .history import connect
from .hosted import hosted_migrate, repository
from .git_provider import configured
from .posture import tick, verify, audit
from .posture_store import save


def once():
    with connect(os.environ['APPSEC_DATABASE_URL']) as conn:
        hosted_migrate(conn)
        keys=conn.execute('SELECT repo_id,environment FROM posture_schedules ORDER BY repo_id,environment').fetchall()
    for repo,environment in keys:
        with connect(os.environ['APPSEC_DATABASE_URL']) as conn:
            row=conn.execute('SELECT state,integration FROM posture_schedules WHERE repo_id=%s AND environment=%s FOR UPDATE SKIP LOCKED',(repo,environment)).fetchone()
            if not row:continue
            state,integration=row
            at=datetime.now(timezone.utc).isoformat()
            provider=configured(integration,state['repository'])
            tick(state,provider,at)
            for pid,p in state['plans'].items():
                if p['status'] in ('pr_open','verification_failed'):
                    try:verify(state,provider,pid,'poll:'+str(int(time.time())//60),at)
                    except Exception:audit(state,'verification_unavailable',at,plan=pid,reason='provider unavailable; finding remains open')
            save(conn,repo,environment,state)


if __name__=='__main__':
    while True:
        try:once()
        except Exception:logging.error('{"event":"posture_worker_failure","detail":"operation failed; details suppressed"}')
        time.sleep(10)
