#!/usr/bin/env python3
"""Synthetic SaaS performance measurement against a disposable PostgreSQL.

No external calls, no real payments. Results are written to
docs/performance-saas.json and are environment-specific.
"""

import json
import os
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "performance-saas.json"
DSN = os.environ.get("APPSEC_TEST_DATABASE_URL")
if not DSN:
    print("APPSEC_TEST_DATABASE_URL required", file=sys.stderr)
    raise SystemExit(2)
os.environ["APPSEC_SAAS_ENABLED"] = "true"
os.environ.setdefault("APPSEC_BILLING_PROVIDER", "mock")
sys.path.insert(0, str(ROOT))

from appsec import saas, saas_api
from appsec.history import connect
from appsec.migrations import upgrade


def timed(name, fn):
    started = time.perf_counter()
    result = fn()
    elapsed = time.perf_counter() - started
    return {"name": name, "seconds": round(elapsed, 4), "result": result}


def provision(conn):
    org = str(uuid.uuid4())
    user = "bench-" + uuid.uuid4().hex[:12]
    conn.execute("INSERT INTO organizations VALUES (%s,%s)", (org, "Benchmark"))
    conn.execute("INSERT INTO memberships VALUES (%s,%s,'organization_admin')", (org, user))
    saas_api.enroll(org, saas_api.Workspace(name="default"), user="platform-bench", conn=conn)
    conn.commit()
    return org, user


def main():
    results = {"observed_at": datetime.now(UTC).isoformat(), "database": "PostgreSQL 16 (disposable)"}
    with connect(DSN) as conn:
        upgrade(conn)
        conn.execute(
            "INSERT INTO platform_administrators VALUES ('platform-bench') ON CONFLICT DO NOTHING"
        )
        org, user = provision(conn)

        def consumes():
            started = time.perf_counter()
            for i in range(500):
                saas.consume(conn, org, "api_requests", f"bench-{i}", 1)
            conn.commit()
            return {"events": 500, "per_second": round(500 / (time.perf_counter() - started))}

        results["usage_accounting"] = timed("500 idempotent usage events", consumes)

        def idempotent():
            with connect(DSN) as c:
                body = saas_api.Signup(name="Duplicate", workspace="default", plan="community")
                subject = "dup-" + uuid.uuid4().hex[:12]
                saas_api.signup(body, user=subject, conn=c, idempotency_key="same")
                c.commit()
                started = time.perf_counter()
                for _ in range(20):
                    saas_api.signup(body, user=subject, conn=c, idempotency_key="same")
                c.commit()
                return {"duplicates": 20, "seconds": round(time.perf_counter() - started, 4)}

        results["duplicate_requests"] = timed("20 duplicate signups", idempotent)

        def history():
            with connect(DSN) as c:
                rows = [
                    (org, "evaluations", f"hist-{i}", "2026-12", 1, datetime.now(UTC))
                    for i in range(2000)
                ]
                with c.cursor() as cur:
                    cur.executemany(
                        "INSERT INTO saas_usage(org_id,metric,event_key,period,amount,occurred_at) VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                        rows,
                    )
                c.commit()
                first = time.perf_counter()
                c.execute(
                    "SELECT metric,event_key,period,amount,occurred_at FROM saas_usage WHERE org_id=%s ORDER BY occurred_at DESC,metric,event_key LIMIT 101 OFFSET 0",
                    (org,),
                ).fetchall()
                head = time.perf_counter() - first
                last = time.perf_counter()
                c.execute(
                    "SELECT metric,event_key,period,amount,occurred_at FROM saas_usage WHERE org_id=%s ORDER BY occurred_at DESC,metric,event_key LIMIT 101 OFFSET 1900",
                    (org,),
                ).fetchall()
                tail = time.perf_counter() - last
                return {
                    "rows": 2000,
                    "first_page_ms": round(head * 1000, 2),
                    "deep_page_ms": round(tail * 1000, 2),
                }

        results["large_history"] = timed("2000-row usage history", history)

        def concurrent():
            def one(_):
                with connect(DSN) as c:
                    body = saas_api.Signup(
                        name="Concurrent", workspace="default", plan="community"
                    )
                    subject = "concurrent-" + uuid.uuid4().hex[:16]
                    started = time.perf_counter()
                    saas_api.signup(body, user=subject, conn=c, idempotency_key="c")
                    c.commit()
                    return time.perf_counter() - started

            started = time.perf_counter()
            with ThreadPoolExecutor(max_workers=8) as pool:
                samples = list(pool.map(one, range(40)))
            elapsed = time.perf_counter() - started
            return {
                "requests": 40,
                "concurrency": 8,
                "seconds": round(elapsed, 4),
                "per_second": round(40 / elapsed),
                "p50_ms": round(sorted(samples)[len(samples) // 2] * 1000, 2),
                "max_ms": round(max(samples) * 1000, 2),
            }

        results["concurrent_signups"] = timed("40 concurrent signups", concurrent)

        def subscription():
            started = time.perf_counter()
            saas_api.subscription(
                org,
                saas_api.SubscriptionChange(plan="professional"),
                user=user,
                conn=conn,
                idempotency_key="bench-sub",
            )
            conn.commit()
            for _ in range(20):
                saas_api.subscription(
                    org,
                    saas_api.SubscriptionChange(plan="professional"),
                    user=user,
                    conn=conn,
                    idempotency_key="bench-sub",
                )
            conn.commit()
            return {"duplicates": 20, "seconds": round(time.perf_counter() - started, 4)}

        results["subscription_idempotency"] = timed("subscription replay", subscription)

    OUT.write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps(results, indent=2))
    print(f"Saved {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
