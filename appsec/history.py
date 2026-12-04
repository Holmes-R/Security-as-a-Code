"""Optional PostgreSQL store; all ingestion is atomic and append-only."""
from pathlib import Path
from .core import InputError, canonical, digest
from .milestone2 import replay


def connect(dsn):
    try:
        import psycopg
        return psycopg.connect(dsn)
    except ImportError:
        raise InputError('history: install appsec[postgres]') from None


def migrate(conn):
    with conn.transaction():
        conn.execute('SELECT pg_advisory_xact_lock(7823452)')
        conn.execute((Path(__file__).parent/'migrations/001_history.sql').read_text())


def ingest(conn, run):
    replay(run)
    from psycopg.types.json import Jsonb
    with conn.transaction():
        conn.execute('SELECT pg_advisory_xact_lock(7823453)')
        old = conn.execute('SELECT body FROM appsec_runs WHERE id=%s',(run['run_id'],)).fetchone()
        if old:
            if old[0] != run: raise InputError('history.run_id: conflicting content')
            return
        p = run['effective']; pid = digest(canonical(p))
        conn.execute('INSERT INTO appsec_policies VALUES (%s,%s) ON CONFLICT DO NOTHING',(pid,Jsonb(p)))
        conn.execute('INSERT INTO appsec_runs VALUES (%s,%s,%s)',(run['run_id'],pid,Jsonb(run)))
        for r in run['decision']['results']:
            e = run['evidence'].get(r['control_id']); eid = digest(canonical(e))
            conn.execute('INSERT INTO appsec_evidence VALUES (%s,%s) ON CONFLICT DO NOTHING',(eid,Jsonb(e)))
            conn.execute('INSERT INTO appsec_results VALUES (%s,%s,%s,%s)',(run['run_id'],r['control_id'],eid,Jsonb(r)))
        conn.execute('INSERT INTO appsec_gates VALUES (%s,%s)',(run['run_id'],Jsonb({'gate':run['decision']['gate']})))
