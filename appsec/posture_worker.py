"""Durable dispatcher. Existing process_schedule remains directly testable and transactional."""

import os
import signal
import subprocess
import sys
import time
import uuid
from datetime import UTC, datetime

from . import jobs
from .config import Settings, activate, current_settings
from .database import connection as connect
from .git_provider import configured
from .hosted import hosted_migrate
from .posture import audit, tick, verify
from .posture_store import save
from .telemetry import ErrorTracker, emit, metric, span

stopping = False


def process_schedule(repo, environment, fence=None):
    cfg = current_settings()
    with connect(cfg.database_url) as conn:
        from .saas import repository_guard

        repository_guard(conn, repo)
        row = conn.execute(
            "SELECT state,integration FROM posture_schedules WHERE repo_id=%s AND environment=%s FOR UPDATE SKIP LOCKED",
            (repo, environment),
        ).fetchone()
        if not row:
            return False
        state, integration = row
        pin=conn.execute('SELECT p.pin,p.body FROM active_policy_pins a JOIN trusted_policy_pins p ON (p.repo_id,p.pin)=(a.repo_id,a.pin) WHERE a.repo_id=%s AND a.environment=%s',(repo,environment)).fetchone()
        if pin:state['trusted_policy']={'pin':pin[0],'bundle':pin[1]}
        else:state.pop('trusted_policy',None)
        at = datetime.now(UTC).isoformat()
        before_events = len(state["timeline"])
        provider = configured(integration, state["repository"])
        config_digest = getattr(provider, "configuration_digest", None)
        if (
            isinstance(config_digest, str)
            and state.get("integration_version") != config_digest
        ):
            state["integration_version"] = config_digest
            audit(state, "configuration_changed", at, digest=config_digest)

        with span("evaluation", cfg.trace_endpoint):
            changed = tick(state, provider, at)
        for pid, plan in state["plans"].items():
            if plan["status"] == "pr_open" or (
                plan["status"] == "verification_failed"
                and plan.get("verification", {}).get("decision") == "unknown"
            ):
                try:
                    verify(
                        state, provider, pid, "poll:" + str(int(time.time()) // 60), at
                    )
                except Exception:  # noqa: BLE001 -- Provider failures must remain unknown, without logging source.
                    audit(
                        state,
                        "verification_unavailable",
                        at,
                        plan=pid,
                        reason="provider unavailable; finding remains open",
                    )
        if changed or len(state["timeline"]) != before_events:
            save(conn, repo, environment, state)
        if fence:
            fence(conn)
        return True


def once():
    """Enqueue one idempotent polling event per schedule per 10-second dispatcher slot."""
    cfg = current_settings()
    with connect(cfg.database_url) as conn:
        keys = conn.execute(
            "SELECT repo_id,environment FROM posture_schedules ORDER BY repo_id,environment"
        ).fetchall()
        for repo, environment in keys:
            jobs.enqueue(
                conn, repo, environment, int(time.time()) // 10, cfg.job_attempts
            )
        jobs.prune(conn, cfg)


def supervise(job, worker_id, cfg):
    started = time.monotonic()
    last_beat = 0
    env = dict(
        os.environ,
        APPSEC_JOB_ID=job["id"],
        APPSEC_JOB_TOKEN=job["token"],
        APPSEC_CORRELATION_ID=job["id"],
    )
    # Suppress all child/native output; persist only allowlisted terminal error codes.
    child = subprocess.Popen(
        [sys.executable, "-m", "appsec.job_runner"],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    reason = None
    try:
        while child.poll() is None:
            if stopping:
                reason = "worker_shutdown"
                break
            if time.monotonic() - started > cfg.job_timeout:
                reason = "timeout"
                break
            if time.monotonic() - last_beat >= cfg.heartbeat_seconds:
                with connect(cfg.database_url) as conn:
                    jobs.heartbeat(conn, worker_id, job["id"])
                    row = conn.execute(
                        "SELECT cancel_requested,lease_token FROM reliable_jobs WHERE id=%s",
                        (job["id"],),
                    ).fetchone()
                if not row or str(row[1]) != job["token"]:
                    reason = "lease_lost"
                    break
                if row[0]:
                    reason = "cancelled"
                    break
                last_beat = time.monotonic()
            time.sleep(0.2)
        if reason:
            os.killpg(child.pid, signal.SIGTERM)
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait()
        else:
            reason = "busy" if child.returncode == 75 else "operation_failed"
        success = child.returncode == 0
    except BaseException:
        try:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait()
        except ProcessLookupError:
            pass
        raise
    with connect(cfg.database_url) as conn:
        status = jobs.finish(conn, job, success, cfg, reason)
        jobs.heartbeat(conn, worker_id)
    metric("appsec_jobs_total", status=status or "lease_lost")
    metric("appsec_job_seconds_sum", time.monotonic() - started)
    emit(
        "job_finished",
        job_id=job["id"],
        attempt=job["attempt"],
        status=status or "lease_lost",
    )


def stop(signum, frame):
    global stopping
    stopping = True


def main():
    cfg = Settings.from_env().validate_startup(worker=True)
    activate(cfg)
    from .migrations import verify as verify_schema

    with connect(cfg.database_url) as conn:
        if cfg.auto_migrate:
            hosted_migrate(conn)
        else:
            verify_schema(conn)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    worker_id = str(uuid.uuid4())
    last_enqueue = 0
    from pathlib import Path

    Path(cfg.worker_id_file).write_text(worker_id)
    while not stopping:
        try:
            if time.monotonic() - last_enqueue >= 10:
                once()
                from .policy_service import publish_due
                with connect(cfg.database_url) as publication_conn:
                    publish_due(publication_conn)
                    from .analytics_api import due_reports
                    due_reports(publication_conn)
                    from .enterprise_api import deliver_due
                    deliver_due(publication_conn)
                last_enqueue = time.monotonic()
            with connect(cfg.database_url) as conn:
                jobs.heartbeat(conn, worker_id)
                job = jobs.claim(conn, cfg)
            if job:
                supervise(job, worker_id, cfg)
            else:
                time.sleep(0.5)
        except Exception as exc:  # noqa: BLE001 -- Worker boundary emits only sanitized error class.
            ErrorTracker(cfg.error_endpoint).capture(exc, "worker")
            time.sleep(1)
    emit("shutdown", component="worker")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001 -- Startup boundary must not print connection credentials.
        ErrorTracker().capture(exc, "worker_startup")
        raise SystemExit(2) from None
