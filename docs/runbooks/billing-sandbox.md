# Runbook — sandbox billing

Billing is sandbox-only. Do not configure live payment credentials.

## Providers

- `mock` — deterministic, used in development and tests. Rejected outside development.
- `sandbox-gateway` — operator HTTPS endpoint; sends an idempotency key and expects a subscription
  id plus `test_only: true`.
- `stripe-test` — requires `APPSEC_BILLING_STRIPE_KEY` starting with `sk_test_`. A live key is
  rejected before any request.

## Webhook verification

- HMAC-SHA256 over `<timestamp>.<body>` using `APPSEC_BILLING_WEBHOOK_SECRET`.
- Reject timestamps older than five minutes.
- Body is bounded to 64 KB.
- Event IDs are deduplicated; sequence numbers reject stale events.
- An invalid signature returns 400 and records no state.

## Handling a failed payment

1. The provider sends `past_due`. The tenant becomes read-only for paid features.
2. An `open` invoice is recorded.
3. Recovery is a new `active` event with a higher sequence.
4. No email is sent; the customer sees the state in the portal and the invoice list.

## Testing without charges

Use `APPSEC_BILLING_PROVIDER=mock` or `stripe-test` with a test key. Never use `sk_live_`.
`bash scripts/check-saas.sh` runs the full sandbox flow against a disposable database.
