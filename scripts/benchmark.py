"""Generated-data benchmarks. Local compute is NOT a substitute for PostgreSQL/HTTP load testing."""

import argparse
import asyncio
import json
import logging
import os
import platform
import statistics
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from appsec import posture, telemetry
from appsec.adapters import django_source
from appsec.core import target
from appsec.milestone2 import make_run, resolve


def stats(samples):
    values = sorted(samples)
    return {
        "samples": len(values),
        "median_ms": statistics.median(values) * 1000,
        "p95_ms": values[min(len(values) - 1, int(len(values) * 0.95))] * 1000,
        "max_ms": max(values) * 1000,
    }


def fixtures(index, repository="generated/repository"):
    policy = {
        "version": 2,
        "application": "generated",
        "controls": {
            "django.hsts": {
                "mandatory": True,
                "scope": "committed-tree",
                "parameters": {"min_seconds": 3600, "settings_path": "settings.py"},
            }
        },
    }
    t = target(repository, "a" * 40)
    evidence = django_source(
        "DEBUG=False\nSECURE_HSTS_SECONDS=" + str(0 if index % 2 else 7200) + "\n",
        "settings.py",
        t,
    )
    return policy, t, evidence


def task(index, repository="generated/repository"):
    policy, t, e = fixtures(index, repository)
    return make_run(
        "generated-" + str(index),
        resolve(policy, {"version": 2, "application": "generated", "controls": {}}),
        t,
        {"django.hsts": e},
        {"version": 1, "exceptions": []},
        "2026-12-04T00:00:00Z",
    )


async def http_benchmark(count):
    import httpx

    from appsec.hosted import app

    telemetry.log.setLevel(logging.CRITICAL)
    samples = []
    # Real ASGI/middleware route, no socket, TLS, identity service, pool or database.
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://local"
    ) as client:
        for _ in range(count):
            start = time.perf_counter()
            response = await client.get("/health/live")
            assert response.status_code == 200
            samples.append(time.perf_counter() - start)
    return stats(samples)


def database_benchmark(count, query_count):
    """Explicitly destructive only in a newly provisioned appsec_bench* database; no production DSN fallback."""
    from psycopg.types.json import Jsonb

    from appsec.history import connect, ingest
    from appsec.migrations import upgrade

    dsn = os.environ["APPSEC_BENCH_DATABASE_URL"]
    with connect(dsn) as conn:
        name = conn.execute("SELECT current_database()").fetchone()[0]
        if not name.startswith("appsec_bench"):
            raise RuntimeError("benchmark database name must start with appsec_bench")
        upgrade(conn)
        org, app, repo = [str(uuid.uuid4()) for _ in range(3)]
        conn.execute(
            "INSERT INTO organizations VALUES (%s,%s)", (org, "Generated benchmark")
        )
        conn.execute(
            "INSERT INTO applications VALUES (%s,%s,%s)", (app, org, "Generated")
        )
        conn.execute(
            "INSERT INTO repositories VALUES (%s,%s,%s)",
            (repo, app, "generated/" + repo),
        )
        for index in range(count):
            run = task(index, "generated/" + repo)
            run["run_id"] = str(uuid.uuid4())
            ingest(conn, run)
            conn.execute(
                "INSERT INTO hosted_runs VALUES (%s,%s,%s)",
                (repo, "generated-" + str(index), run["run_id"]),
            )
        conn.commit()
        samples = []
        for _ in range(query_count):
            start = time.perf_counter()
            conn.execute(
                "SELECT external_id,commit_sha,gate,evaluated_at FROM hosted_run_summaries WHERE repo_id=%s ORDER BY evaluated_at DESC,external_id LIMIT 20",
                (repo,),
            ).fetchall()
            samples.append(time.perf_counter() - start)
        plan = conn.execute(
            "EXPLAIN (ANALYZE,FORMAT JSON) SELECT external_id,gate FROM hosted_run_summaries WHERE repo_id=%s ORDER BY evaluated_at DESC,external_id LIMIT 20",
            (repo,),
        ).fetchone()[0]
        result = {
            "rows_generated": count,
            "dashboard_summary_query": stats(samples),
            "query_plan": plan,
        }
        actor = "benchmark-" + uuid.uuid4().hex
        conn.execute("INSERT INTO memberships VALUES (%s,%s,'auditor')", (org, actor))
        conn.commit()
    import subprocess
    import tempfile
    from unittest.mock import patch

    from fastapi.testclient import TestClient

    from appsec import hosted, jobs, posture_worker
    from appsec.config import Settings

    with tempfile.TemporaryDirectory(prefix="appsec-bench-") as temporary:
        root = Path(temporary) / "repo"
        root.mkdir()
        for args in [
            ("init", "-b", "main"),
            ("config", "user.name", "Benchmark"),
            ("config", "user.email", "benchmark@example.invalid"),
        ]:
            subprocess.run(
                ["git", "-C", str(root), *args], check=True, capture_output=True
            )
        (root / "settings.py").write_text("SECURE_HSTS_SECONDS=7200\n")
        for args in [("add", "."), ("commit", "-m", "generated fixture")]:
            subprocess.run(
                ["git", "-C", str(root), *args], check=True, capture_output=True
            )
        registry = Path(temporary) / "integrations.json"
        registry.write_text(
            json.dumps(
                {
                    "benchmark": {
                        "provider": "local",
                        "path": str(root),
                        "repository": "generated/" + repo,
                    }
                }
            )
        )
        with patch.dict(
            os.environ,
            {
                "APPSEC_ENV": "testing",
                "APPSEC_AUTO_MIGRATE": "true",
                "APPSEC_DATABASE_URL": dsn,
                "APPSEC_INTEGRATIONS_FILE": str(registry),
                "OIDC_ISSUER": "http://identity.test",
                "OIDC_JWKS_URL": "http://identity.test/certs",
                "OIDC_CLIENT_ID": "benchmark",
            },
        ):
            hosted.app.dependency_overrides[hosted.subject] = lambda: actor
            try:
                with TestClient(hosted.app) as client:
                    samples = []
                    for _ in range(query_count):
                        start = time.perf_counter()
                        r = client.get("/api/v1/repositories/" + repo + "/run-history")
                        assert r.status_code == 200, r.text
                        samples.append(time.perf_counter() - start)
                    result["authorized_api_run_history"] = stats(samples)
            finally:
                hosted.app.dependency_overrides.clear()
            cfg = Settings.from_env()
            job_count = min(100, count)
            with connect(dsn) as conn:
                for i in range(job_count):
                    state = posture.initial(
                        app, "bench-" + str(i), "generated/" + repo, fixtures(0)[0]
                    )
                    conn.execute(
                        "INSERT INTO posture_schedules(repo_id,environment,application_id,integration,state) VALUES (%s,%s,%s,%s,%s)",
                        (repo, "bench-" + str(i), app, "benchmark", Jsonb(state)),
                    )
                    jobs.enqueue(conn, repo, "bench-" + str(i), 1, 2)

            def consume(_):
                completed = 0
                while True:
                    with connect(dsn) as conn:
                        job = jobs.claim(conn, cfg)
                    if not job:
                        return completed

                    def complete(conn, current=job):
                        jobs.fence(conn, current["id"], current["token"])
                        jobs.finish(conn, current, True, cfg)

                    assert posture_worker.process_schedule(
                        job["repo"], job["environment"], complete
                    )
                    completed += 1

            start = time.perf_counter()
            with ThreadPoolExecutor(max_workers=4) as executor:
                completed = sum(executor.map(consume, range(4)))
            duration = time.perf_counter() - start
            result["durable_job_throughput"] = {
                "jobs": completed,
                "seconds": duration,
                "jobs_per_second": completed / duration,
                "workers": 4,
                "scope": "PostgreSQL queue, Git collector, evaluator and fenced persistence; excludes subprocess launch",
            }
    return result


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--samples", type=int, default=500)
    p.add_argument("--database-rows", type=int, default=0)
    p.add_argument("--output", default="runs/m6/performance.json")
    a = p.parse_args()
    if a.samples < 1 or a.database_rows < 0:
        p.error("positive sample count required")
    task(0)  # warm imports
    samples = []
    for i in range(a.samples):
        start = time.perf_counter()
        task(i)
        samples.append(time.perf_counter() - start)
    start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=4) as executor:
        list(executor.map(task, range(a.samples)))
    elapsed = time.perf_counter() - start
    report = {
        "version": 1,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpu_count": os.cpu_count(),
        "evaluation": stats(samples),
        "compute_task_throughput": {
            "tasks": a.samples,
            "workers": 4,
            "seconds": elapsed,
            "tasks_per_second": a.samples / elapsed,
            "scope": "collector and evaluator only; excludes durable queue, subprocess, network and PostgreSQL",
        },
        "asgi_liveness_api": asyncio.run(http_benchmark(a.samples)),
        "database": {"status": "not measured: no disposable database supplied"},
        "background_dispatcher": {
            "status": "not measured: requires disposable PostgreSQL and killable worker processes"
        },
    }
    if a.database_rows:
        report["database"] = database_benchmark(a.database_rows, a.samples)
        report["background_dispatcher"] = {
            "status": "see database.durable_job_throughput; supervisor launch overhead excluded"
        }
    output = Path(a.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
