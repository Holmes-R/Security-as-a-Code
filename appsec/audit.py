"""Transactional, allowlisted business audit events. Never persist request/exception bodies here."""

from psycopg.types.json import Jsonb

from .telemetry import correlation_id

ALLOWED = {
    "policy_version",
    "control",
    "decision",
    "gate",
    "role",
    "status",
    "environment",
    "digest",
    "sequence",
    "count",
    "version",
}


def sanitize(details):
    result = {}
    for key, value in details.items():
        if key not in ALLOWED:
            continue
        if type(value) in (bool, int, float):
            result[key] = value
        elif type(value) is str and len(value) <= 128:
            # Only bounded identifiers/enumerations. Free-form reasons, names, diffs and source are excluded.
            import re

            if re.fullmatch(r"[A-Za-z0-9_.:-]+", value):
                result[key] = value
    return result


def record(conn, org, actor, event, resource="", *, previous_ref=None, new_ref=None, outcome="success", **details):
    from .saas import audit_usage

    # Changing an existing role does not allocate a user seat after downgrade.
    existing_seat = event in {"membership.changed", "membership.synchronized"} and previous_ref is not None
    if outcome == "success" and not existing_seat:
        audit_usage(conn, org, event, resource)
    conn.execute(
        "INSERT INTO audit_events(org_id,actor,event,resource,correlation_id,details,previous_ref,new_ref,outcome) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
        (
            org,
            str(actor),
            event,
            str(resource),
            correlation_id.get(),
            Jsonb(sanitize(details)),
            previous_ref, new_ref, outcome,
        ),
    )
