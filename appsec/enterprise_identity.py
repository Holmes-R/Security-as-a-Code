"""Operator-approved group mapping; never trusts a caller-supplied role or organization."""
from .audit import record
from .iam import ORG_ROLES


def synchronize(conn,organization,subjects,group_roles):
    if any(role not in ORG_ROLES for role in group_roles.values()):raise ValueError('organization role required')
    from .saas import feature

    feature(conn,organization,"enterprise_identity")
    seen={}
    for subject,groups in subjects.items():
        roles={group_roles[group] for group in groups if group in group_roles}
        if len(roles)>1:raise ValueError('conflicting group mappings')
        if roles:seen[subject]=next(iter(roles))
    for subject,role in seen.items():
        old=conn.execute('SELECT role FROM memberships WHERE org_id=%s AND subject=%s FOR UPDATE',(organization,subject)).fetchone()
        if old and old[0]==role:continue
        conn.execute('INSERT INTO memberships VALUES (%s,%s,%s) ON CONFLICT(org_id,subject) DO UPDATE SET role=EXCLUDED.role',(organization,subject,role))
        record(conn,organization,'service:identity','membership.synchronized',subject,previous_ref=old[0] if old else None,new_ref=role)
    return {'synchronized':len(seen)}
