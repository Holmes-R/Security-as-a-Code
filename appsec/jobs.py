"""Durable at-least-once schedule jobs with lease fencing, cancellation and dead letters."""

import uuid

from .core import InputError


def backoff(attempt, base=5, cap=900):
    if attempt < 1:
        raise ValueError("attempt must be positive")
    return min(cap, base * 2 ** min(attempt - 1, 30))


def enqueue(conn, repo, environment, slot, max_attempts=5):
    key = f"{repo}:{environment}:{slot}"
    jid = str(uuid.uuid5(uuid.NAMESPACE_URL, "appsec-job:" + key))
    conn.execute(
        "INSERT INTO reliable_jobs(id,repo_id,environment,dedup_key,status,max_attempts) VALUES (%s,%s,%s,%s,'queued',%s) ON CONFLICT DO NOTHING",
        (jid, repo, environment, key, max_attempts),
    )
    return jid


def claim(conn, cfg):
    # Expired exhausted jobs cannot remain invisibly running after a worker crash.
    conn.execute(
        "UPDATE reliable_jobs SET status=CASE WHEN cancel_requested THEN 'cancelled' ELSE 'dead' END,finished_at=now(),error_code='lease_expired' WHERE status='running' AND lease_until<now() AND (attempts>=max_attempts OR cancel_requested)"
    )
    row = conn.execute(
        "SELECT id,repo_id,environment,attempts FROM reliable_jobs WHERE cancel_requested=false AND attempts<max_attempts AND ((status IN ('queued','retry') AND available_at<=now()) OR (status='running' AND lease_until<now())) ORDER BY available_at,id LIMIT 1 FOR UPDATE SKIP LOCKED"
    ).fetchone()
    if not row:
        return None
    token = str(uuid.uuid4())
    lease_seconds = cfg.job_timeout + 15
    conn.execute(
        "UPDATE reliable_jobs SET status='running',attempts=attempts+1,lease_token=%s,lease_until=now()+(%s * interval '1 second'),error_code=NULL WHERE id=%s",
        (token, lease_seconds, row[0]),
    )
    conn.execute(
        "INSERT INTO operation_counters VALUES ('appsec_job_attempts_total',1) ON CONFLICT (name) DO UPDATE SET value=operation_counters.value+1"
    )
    return {
        "id": str(row[0]),
        "repo": str(row[1]),
        "environment": row[2],
        "attempt": row[3] + 1,
        "token": token,
    }


def fence(conn, job_id, token):
    row = conn.execute(
        "SELECT status,cancel_requested,lease_token,lease_until>now() FROM reliable_jobs WHERE id=%s FOR UPDATE",
        (job_id,),
    ).fetchone()
    if not row or row[0] != "running" or row[1] or str(row[2]) != token or not row[3]:
        raise InputError("job lease lost or cancelled; rollback required")


def finish(conn, job, success, cfg, error="operation_failed"):
    row = conn.execute(
        "SELECT cancel_requested,attempts,max_attempts,status FROM reliable_jobs WHERE id=%s AND lease_token=%s FOR UPDATE",
        (job["id"], job["token"]),
    ).fetchone()
    if not row:
        return
    if row[3] in ("succeeded", "cancelled", "dead"):
        return row[3]
    status = (
        "cancelled"
        if row[0]
        else "succeeded"
        if success
        else "dead"
        if row[1] >= row[2]
        else "retry"
    )
    delay = backoff(row[1], cfg.retry_base, cfg.retry_cap)
    conn.execute(
        "UPDATE reliable_jobs SET status=%s,available_at=now()+(%s * interval '1 second'),finished_at=CASE WHEN %s IN ('succeeded','dead','cancelled') THEN now() ELSE NULL END,lease_until=NULL,error_code=%s WHERE id=%s AND lease_token=%s",
        (status, delay, status, None if success else error, job["id"], job["token"]),
    )
    conn.execute(
        "INSERT INTO operation_counters VALUES (%s,1) ON CONFLICT (name) DO UPDATE SET value=operation_counters.value+1",
        ("appsec_jobs_" + status + "_total",),
    )
    from .audit import record

    org = conn.execute(
        "SELECT a.org_id FROM repositories r JOIN applications a ON a.id=r.app_id WHERE r.id=%s",
        (job["repo"],),
    ).fetchone()[0]
    record(conn, org, "service:worker", "job." + status, job["id"], status=status)
    return status


def heartbeat(conn, worker_id, job_id=None):
    conn.execute(
        "INSERT INTO worker_heartbeats VALUES (%s,now(),%s) ON CONFLICT (id) DO UPDATE SET last_seen=now(),active_job=EXCLUDED.active_job",
        (worker_id, job_id),
    )


def prune(conn, cfg):
    # Replay evidence and audit are intentionally NOT removed by operational retention.
    conn.execute(
        "DELETE FROM reliable_jobs WHERE status IN ('succeeded','cancelled') AND finished_at<now()-(%s * interval '1 day')",
        (cfg.job_retention_days,),
    )
    conn.execute(
        "DELETE FROM posture_deliveries WHERE received_at<now()-(%s * interval '1 day')",
        (cfg.delivery_retention_days,),
    )
    conn.execute(
        "DELETE FROM worker_heartbeats WHERE last_seen<now()-interval '7 days'"
    )
