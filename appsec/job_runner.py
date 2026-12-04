"""Isolated killable evaluation subprocess with a final transaction fence."""

import os

from .config import Settings, activate
from .database import connection as connect
from .jobs import fence, finish
from .posture_worker import process_schedule
from .telemetry import correlation_id, trace_id


def main():
    cfg = Settings.from_env().validate_startup(worker=True)
    activate(cfg)
    jid = os.environ["APPSEC_JOB_ID"]
    token = os.environ["APPSEC_JOB_TOKEN"]
    correlation_id.set(os.environ.get("APPSEC_CORRELATION_ID", jid))
    trace_id.set(jid.replace("-", ""))
    with connect(cfg.database_url) as conn:
        fence(conn, jid, token)
        row = conn.execute(
            "SELECT repo_id,environment FROM reliable_jobs WHERE id=%s", (jid,)
        ).fetchone()

    def complete(conn):
        fence(conn, jid, token)
        finish(conn, {"id": jid, "token": token, "repo": str(row[0])}, True, cfg)

    result = process_schedule(row[0], row[1], complete)
    return 0 if result else 75


if __name__ == "__main__":
    raise SystemExit(main())
