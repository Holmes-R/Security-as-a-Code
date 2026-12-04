"""Operator commands; database/schema authority is required, never an unauthenticated API."""

import argparse

from .audit import record
from .config import Settings
from .history import connect
from .migrations import upgrade, verify


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "command",
        choices=[
            "migrate",
            "verify",
            "grant-platform",
            "revoke-platform",
            "prune",
            "worker-health",
        ],
    )
    parser.add_argument("--subject")
    args = parser.parse_args()
    cfg = Settings.from_env()
    with connect(cfg.database_url) as conn:
        if args.command == "migrate":
            upgrade(conn)
        elif args.command == "verify":
            verify(conn)
        elif args.command in ("grant-platform", "revoke-platform"):
            if not args.subject:
                parser.error("--subject required")
            if args.command == "grant-platform":
                conn.execute(
                    "INSERT INTO platform_administrators VALUES (%s) ON CONFLICT DO NOTHING",
                    (args.subject,),
                )
            else:
                conn.execute(
                    "DELETE FROM platform_administrators WHERE subject=%s",
                    (args.subject,),
                )
            record(conn, None, "operator", args.command, args.subject)
        elif args.command == "prune":
            from .jobs import prune

            prune(conn, cfg)
            record(conn, None, "operator", "retention.applied")
        else:
            from pathlib import Path

            try:
                worker_id = Path(cfg.worker_id_file).read_text().strip()
            except OSError:
                return 1
            row = conn.execute(
                "SELECT EXISTS(SELECT 1 FROM worker_heartbeats WHERE id=%s AND last_seen>now()-(%s * interval '1 second'))",
                (worker_id, cfg.worker_stale_seconds),
            ).fetchone()
            if not row[0]:
                return 1
    print("Operation completed.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001 -- Operator errors must never expose secret values.
        from .telemetry import ErrorTracker

        ErrorTracker().capture(exc, "management")
        raise SystemExit(2) from None
