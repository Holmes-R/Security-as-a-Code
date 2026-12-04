"""Central permission catalog. Legacy roles retain their original powers."""

PERMISSIONS = {
    "developer": {"read", "request"},
    "auditor": {"read"},
    "security_engineer": {"read", "request", "manage", "approve"},
    "organization_admin": {"read", "request", "manage", "approve", "members"},
    "platform_admin": {"read", "request", "manage", "approve", "members", "platform"},
    "admin": {"read", "request", "manage", "approve", "members"},
    "manager": {"read", "request", "manage"},
    "approver": {"read", "request", "approve"},
}
ORG_ROLES = set(PERMISSIONS) - {"platform_admin"}


def allowed(role, permission):
    return permission in PERMISSIONS.get(role, set())


def platform_admin(conn, subject):
    row = conn.execute(
        "SELECT EXISTS(SELECT 1 FROM platform_administrators WHERE subject=%s)",
        (subject,),
    ).fetchone()
    return bool(row and row[0] is True)
