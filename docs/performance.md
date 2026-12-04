# Milestone 6 performance measurements

Measured locally on 4 December 2026 using generated non-secret settings and decisions. Machine reported Linux x86-64, Python 3.14.10, 12 logical CPUs; this is not the production image or a resource-limited deployment. Raw results: [performance-results.json](performance-results.json).

```bash
PYTHONPATH=. .venv/bin/python scripts/benchmark.py --samples 500
```

| Measurement | Median | p95 | Scope |
| --- | --- | --- | --- |
| Static collector + policy resolution/evaluation | 0.0962 ms | 0.1033 ms | 500 generated alternating pass/fail HSTS settings, warm imports |
| ASGI liveness API response | 0.3864 ms | 0.4460 ms | 500 sequential real ASGI/middleware requests, no socket/TLS/identity/database |
| Four-thread compute-task throughput | 4,388 tasks/s | n/a | collector/evaluator only; excludes durable queue/process creation/Git network/storage |
| Authorized run-history API | not measured | not measured | requires disposable PostgreSQL |
| Indexed dashboard query | not measured | not measured | requires generated database rows and EXPLAIN ANALYZE |
| Durable background-job throughput | not measured | not measured | requires disposable PostgreSQL and worker collection/persistence |

The liveness maximum was 13.22 ms; short interpreter/event-loop scheduling outliers dominate this small benchmark. Threaded throughput is lower than a naive reciprocal of the single-task median because it includes task submission, Python scheduling and repeated bundle hashing. These results do not establish an API SLO, maximum tenant count or background-job capacity.

The database benchmark is implemented and refuses database names without the `appsec_bench` prefix. Create a **new disposable** PostgreSQL database named `appsec_bench_generated`, supply its DSN through APPSEC_BENCH_DATABASE_URL, then:

```bash
PYTHONPATH=. .venv/bin/python scripts/benchmark.py \
  --samples 500 --database-rows 10000 --output runs/m6/database-performance.json
```

It generates valid run snapshots for a registered benchmark repository, measures the dashboard summary query and records EXPLAIN ANALYZE, measures the authorized run-history API (identity lookup overridden to a generated auditor, membership/SQL authorization preserved), and measures four consumers claiming/collecting/fencing/persisting up to 100 durable jobs against a generated local Git repository. Queue throughput includes SQL/Git/evaluation/persistence and excludes supervisor subprocess-launch overhead. The target database retains immutable benchmark rows; destroy only that disposable database afterward. It never falls back to APPSEC_DATABASE_URL or a production database. Real OIDC, TLS, network latency, a browser renderer and remote provider rate limits remain separate staging load-test dimensions.

Observed limitations: Docker daemon access was denied; no disposable PostgreSQL was available. Consequently database and dispatcher measurements were not fabricated. A cached Python 3.14 synchronous TestClient smoke request stalled under this sandbox and was timeout-terminated; only the asynchronous liveness ASGI route is measured here. Re-run the database/API tests in the supported Python 3.12 image on an unrestricted disposable host.

Source-based bottlenecks to validate, not measured conclusions: history ingestion still takes a global advisory lock; counters and append-only records add transactional writes; pool size bounds API concurrency; plan/finding metadata grows; Git/IdP latency and rate limiting can dominate CPU work. Indexed run summaries and keyset pagination remove timestamp casts and deep offset scans from the new dashboard query path. Frequently rewritten schedule rows no longer retain every historical observation body. Existing offset endpoints remain for compatibility, capped at 10,000 offsets. Establish p95/p99 targets, realistic tenant/run volumes and concurrent CI traffic before accepting a release for production.

## Expanded Milestone 6 follow-up

`performance-followup.json` records the latest generated 500-sample run: evaluation median 0.178 ms/p95 0.188 ms, in-process ASGI liveness median 0.724 ms/p95 1.113 ms and four-thread compute throughput 941 tasks/s. Variation from the prior run reflects a shared local host, not a measured database regression. Dashboard SQL, concurrent durable jobs, TLS and Keycloak latency remain unmeasured because Docker access is denied. No production capacity claim is made.
