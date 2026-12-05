# Analytics and Reporting

Analytics is implemented as an additive FastAPI/React module over persisted evaluations, assignments, compliance assessments/evidence, exceptions, jobs and posture records. Earlier evidence/run contracts and evaluator source remain unchanged. The prior compliance work was present in the working tree and preserved.

## Definitions and windows

All event windows use UTC `[start,end)`, at most 366 days. Rates are fractions, not percentages. Empty denominators return null, never zero. Every metric returns its numerator and denominator where meaningful. Definitions are also returned by the API. Current-state metrics do not imply historical inventory reconstruction.

| Metric | Formula / source | Exclusions |
|---|---|---|
| Total applications | Authorized current application inventory | Restricted applications excluded |
| Applications with active policies | Applications with a posture schedule | This is an assignment proxy; does not prove all repositories adopted current v3 bundles |
| Policy adoption rate | Assigned / current applications | Historical inventory deltas unavailable |
| Control pass/failure/unknown rates | Each outcome / all result rows in selected window | No deduplication across evaluations; each evaluation counts |
| Evidence coverage | Non-unavailable evidence references / result rows | Presence does not prove freshness or completeness |
| Evidence freshness | Approved compliance items expiring after end / approved items | Uses current review status; automated scanner evidence has no general expiry contract |
| Open findings | Current open posture findings | Uninstrumented repositories excluded |
| Active/expired exceptions | Current approved records partitioned at end | Rejected/pending excluded; historical approval transitions not reconstructed |
| Mean time to remediation | Mean seconds from finding's first observed run to passing verification closure | Only complete pairs with closure in window; open findings excluded |
| Verified remediation success | Passing / completed passing or failing verification events | Stale-policy checks excluded; repeated completed attempts count |
| Drift frequency | Observed configuration-change events / elapsed days | Policy/evidence-loss changes excluded |
| Compliance coverage | Latest satisfied / latest applicable assessed requirement/application pairs | Unassessed requirements excluded; not certification coverage |
| Evaluation duration | Mean persisted scheduled duration | CI runs without duration excluded; denominator is measured runs |
| Job failure rate | Dead / (dead + succeeded) jobs created in window | Cancelled, queued, running, retry excluded; current terminal status |

Daily, weekly (Monday UTC), monthly control trends are supported. Comparison uses the immediately preceding equal-duration window for control outcomes and evidence presence. Snapshot metrics deliberately have no previous-period change. Report snapshots record their generation time, filters, definitions and supporting records.

## Backend and authorization

`POST /api/v1/orgs/{org}/analytics/preview` takes timezone-aware start/end, period, optional application/repository/team/environment/policy/category/framework filters. Team/environment are explicitly administered application labels, not inferred from repository names. Policy filtering selects run policy application identifiers. Category filtering selects result rows (`secrets` or `application`). Framework filtering selects applications with mappings. These filters are not semantic policy/framework crosswalks. Policy/category affect evaluation metrics; other metrics use the authorized application cohort.

Organization membership is enforced, then every repository is checked against current application restrictions. Snapshot exports require the original owner, current organization membership and current application/repository permissions. All UI modes retain the same server-side authorization. “Developer” shows authorized applications; it does not invent assignment from ownership metadata.

The backend joins indexed `hosted_run_summaries` to immutable runs, then aggregates bounded record sets. Limit: 10,000 candidate applications and 100,000 runs across current/previous windows; exceeding these fails explicitly. No materialized view is introduced without real database measurements. Migration 008 adds application labels, saved report templates, immutable report history, due-schedule indexes and uniqueness on template/schedule slot.

Labels: `PUT .../applications/{id}/labels` with `{"team":"payments","environment":"production"}` requires manage permission. Templates and schedules are owner-scoped. Export rechecks authorization after permission changes.

## Dashboards and reports

Open **Analytics**. Executive mode shows metric cards, denominator details, previous-period indicators and stacked outcome trends. Security mode adds control/application matrix, approval queue, remediation backlog and drift/verification records. Developer mode links recent runs, evidence history, exceptions and outstanding findings. Charts have exact-value table alternatives and SVG descriptions. Supporting-record buttons expose the records used; unavailable sources are disabled.

A requested charting-library installation was attempted but npm DNS failed (`EAI_AGAIN`). This implementation uses a reusable React/SVG view rather than adding an unresolvable dependency. The matrix uses count cells with failure highlighting; advanced chart-library zooming, separate line/distribution visualizations and interactive heatmap legends remain unimplemented.

The builder saves filters as a named template, previews metrics and stores immutable reports with JSON/CSV/PDF export and owner-only history. Scheduled generation runs through the existing worker; slots are idempotent and locked with `SKIP LOCKED`. Permission revocation disables the schedule and records an audit event. Scheduled windows move forward while preserving duration. External delivery is disabled: no email/webhook destination is accepted, and no external messages are sent. The PDF cross-reference offset defect in the shared metadata exporter was corrected.

CSV/PDF exports contain metric values and denominators. JSON retains the full supporting records and definitions. PDF is suitable for the bounded metric summary, not arbitrary raw-record archives.

## Reproduce

```bash
.venv/bin/python -m unittest discover -s tests -q
.venv/bin/ruff check appsec tests scripts
npm --prefix web run build
.venv/bin/python scripts/benchmark-analytics.py
bash scripts/test-postgres.sh
bash scripts/local.sh
# http://localhost:4180 → Analytics
```

Apply migration 008 with owner credentials before production runtime startup, then reapply `deploy/runtime-grants.sql`. The existing worker drives scheduled reports. Production deployment/secret requirements remain in the deployment runbook.

Synthetic benchmark: 3,000 applications, 30,000 evaluations, exactly 10,000 pass/fail/unknown each, 1,500 policy assignments. Known-dataset assertions pass. Five in-process iterations measured median 35.99 ms, max 36.45 ms; CSV metric generation 0.21 ms. Raw results: [analytics/performance.json](analytics/performance.json). This excludes PostgreSQL, authorization query overhead, network, browser rendering and PDF generation.

## Verification and remaining work

Unit tests cover known denominators, empty populations, UTC bucket boundaries, exclusive end, invalid windows, organization denial and report formats. Existing regression and frontend checks are run as part of the deliverable. The local environment lacks OPA/Gitleaks and denies Docker access, so real-tool, PostgreSQL migration/query/schedule and browser checks remain unverified. No database latency or production throughput is claimed.

Material limitations: the current query path still performs per-repository authorization and some per-finding lookups; benchmark and optimize these against PostgreSQL before large deployments. Framework and policy filters have the scoped meaning above. Exceptions are current-state records; previous approval-state reconstruction is unavailable. Only evaluation-control outcomes have historical bucket trends. Audit/source links are incomplete for aggregate jobs/duration values; those metrics need per-job/per-observation drill-down APIs. Saved template edit/delete and external delivery configuration are not implemented. The module is ready for staging integration, not a production performance certification.

Observed regression: **84 tests discovered, 69 passed, 15 skipped**; Ruff and TypeScript/Vite build passed. The disposable PostgreSQL script failed at Docker socket permission denial. OPA/Gitleaks checks were unavailable in this session.
