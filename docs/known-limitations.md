# Remaining work before production

**Milestone 6 implementation is now present.** The earlier local verification below is Milestone 5 evidence; see [the current production readiness report](production-readiness.md) for new capabilities, verification limits and release requirements.

- Exercise the GitHub Actions workflow on a real project and configure its required check. The local Git demonstration uses synthetic data. GitHub writes and webhook delivery were exercised only through local contracts or mocks.
- The bundled workflow retains v1 artifacts. Hosted CI ingestion accepts v2 runs generated with the matching version of the evaluator. Publishing a policy or approving an exception does not automatically distribute it to remote CI. Supply the trusted policy and approval export to the next evaluation. Archive the matching evaluator for historical replay.
- The demo uses existing Semgrep report fixtures. Live Semgrep execution and deployed HSTS response behavior remain unverified. The Django control inspects a supported static setting.
- The local realm, sample accounts, HTTP endpoints and seeded integrations are development settings. Configure production OIDC, HTTPS, storage, Git provider permissions and credential management separately.
- Schedule rows now retain bounded recent observations/timelines while immutable history retains full records. Validate database and plan/finding growth plus concurrent worker load before increasing polling. The new run-history endpoint uses keyset cursors; compatibility offset endpoints can still shift during concurrent inserts.
- Ruff now passes with documented compatibility exclusions for archived evaluator source; those files were not changed. Full-project Python static typing remains outstanding. See milestone-6.md for current integration and release limitations.
