# Customer help center

Welcome to Security-as-Code. These guides cover the commercial and administrative features. Product
documentation for policies, evidence and integrations remains in the developer documentation.

## Getting started

1. **Create a workspace.** If you have no membership, use the welcome panel to create an
   organization. You become its organization administrator.
2. **Invite your team.** Use Administration → Invitations.
3. **Register an application.** Applications → Register. The first application completes one
   onboarding step.
4. **Create a policy.** Policy workspace → new draft, then publish. This completes the second step.
5. **Submit an evaluation.** Upload a run from CI or the CLI. This completes onboarding.
6. **Review results.** Run history shows the gate and control decisions. Evidence opens the
   originating run.

## Plans and entitlements

Your plan controls limits such as applications, users, evaluations per month, retention days and
integrations. The Customer portal → Overview lists the exact entitlements for your organization.
Near a usage limit (80 %) you receive an in-app notification; the limit itself blocks further
usage with HTTP 429.

## Usage

Usage is counted per UTC calendar month. The Usage section shows counters, current gauges and a
paged history. Replayed events never double count.

## Billing

Billing is sandbox-only in this environment. Changing a plan updates entitlements after the sandbox
provider accepts the command. Invoices are visible in the Billing section. No real payment is taken.

## Settings and retention

You can change the display name, retention window (bounded by your plan) and support contact.
Retention applies to future evidence submissions; existing immutable records require operator
processing.

## Closing your account

Request closure in Settings. The organization becomes read-only. Export your data first. A platform
administrator completes closure after retention and legal review; data is not deleted immediately.

## Support

Create a case in the Support section. Choose a category and describe the issue. Responses appear on
the case in the portal. No external email is sent.

## Data export

The Export section returns paged JSON per domain area. Credentials and object bodies are excluded.
Approved evidence remains available through the evidence export API.
