# Runbook — tenant lifecycle

## Provisioning

- Self-service: a signed-in user with no membership creates an organization through the welcome
  panel (`POST /api/v1/saas/signup`). One active self-service organization per identity is allowed.
- Assisted: a platform administrator enrolls an existing organization with
  `POST /api/v1/saas/platform/tenants/{org}/provision`.
- Both paths require `APPSEC_SAAS_ENABLED=true` and a configured billing provider.

## Suspension

1. Open Platform administration → Tenants → Inspect.
2. Choose `suspended`, supply a reason (audited).
3. Suspension blocks domain writes with HTTP 403; reads remain available to the platform.

## Closure

1. The customer must request closure first (Customer portal → Settings → Request account closure).
   Until then the platform cannot close the tenant.
2. Review outstanding invoices, support cases and legal hold.
3. Perform retention processing out of band; closure does not delete immutable records immediately.
4. Set lifecycle to `closed` with a reason. The tenant becomes read-only.

## Reactivation

Set lifecycle back to `active` with a reason. Entitlements and plan revision are unaffected.
Payment status is independent; a `past_due` tenant stays read-only for paid features until the
billing provider sends an `active` event.

## Escalation

There is no external notification channel. Support responses are stored on the case and shown in
the customer portal. Use the incident form to record operational state.
