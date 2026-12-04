"""Organization administration. Invitations bind to verified OIDC subjects, never email claims."""

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .audit import record


def access(*args):
    from .hosted import access as check
    return check(*args)


def identifier(value):
    from .hosted import identifier as parse
    return parse(value)


def identity(request: Request):
    from .hosted import subject
    return subject(request)


def database():
    from .hosted import db
    yield from db()


User = Annotated[str, Depends(identity)]
Connection = Annotated[Any, Depends(database)]


Role = Literal['developer', 'approver', 'auditor', 'security_engineer', 'organization_admin', 'admin', 'manager']
router = APIRouter()


class InvitationInput(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    subject: str = Field(min_length=1, max_length=255, pattern=r'^[A-Za-z0-9_.:@-]+$')
    role: Role
    expires_at: str

    @field_validator('expires_at')
    @classmethod
    def expiry(cls, value):
        try:
            at = datetime.fromisoformat(value)
            if at.tzinfo is None or at <= datetime.now(UTC):
                raise ValueError('expiry must be a future timezone-aware instant')
        except (ValueError, TypeError):
            raise ValueError('expiry must be a future timezone-aware instant') from None
        return value


class InvitationResult(BaseModel):
    id: str
    status: str


class Member(BaseModel):
    subject: str
    role: str


@router.get('/api/v1/orgs/{org}/members', response_model=list[Member])
def members(org: str, *, user: User, conn: Connection, offset: int = Query(0, ge=0, le=10000)):
    org = identifier(org)
    access(conn, user, org, 'members')
    return [Member(subject=r[0], role=r[1]) for r in conn.execute(
        'SELECT subject,role FROM memberships WHERE org_id=%s ORDER BY subject LIMIT 100 OFFSET %s', (org, offset)
    ).fetchall()]


@router.post('/api/v1/orgs/{org}/invitations', response_model=InvitationResult, status_code=201)
def invite(org: str, body: InvitationInput, *, user: User, conn: Connection):
    org = identifier(org)
    access(conn, user, org, 'members')
    iid = str(uuid.uuid4())
    # Expired pending invitations cannot prevent reinvitation. Same transaction as new record/audit.
    conn.execute("UPDATE organization_invitations SET status='revoked' WHERE org_id=%s AND subject=%s AND status='pending' AND expires_at<=now()", (org, body.subject))
    conn.execute('INSERT INTO organization_invitations(id,org_id,subject,role,invited_by,expires_at) VALUES (%s,%s,%s,%s,%s,%s)',
                 (iid, org, body.subject, body.role, user, body.expires_at))
    record(conn, org, user, 'invitation.created', iid, role=body.role)
    return InvitationResult(id=iid, status='pending')


@router.get('/api/v1/invitations')
def invitations(*, user: User, conn: Connection):
    return [{'id': str(r[0]), 'organization': r[1], 'role': r[2], 'expires_at': r[3].isoformat()} for r in conn.execute(
        "SELECT i.id,o.name,i.role,i.expires_at FROM organization_invitations i JOIN organizations o ON o.id=i.org_id WHERE i.subject=%s AND i.status='pending' AND i.expires_at>now() ORDER BY i.created_at LIMIT 100", (user,)
    ).fetchall()]


@router.post('/api/v1/invitations/{invitation}/accept', response_model=InvitationResult)
def accept(invitation: str, *, user: User, conn: Connection):
    iid = identifier(invitation)
    row = conn.execute('SELECT org_id,subject,role,status,expires_at>now(),invited_by FROM organization_invitations WHERE id=%s FOR UPDATE', (iid,)).fetchone()
    if not row or row[1] != user:
        raise HTTPException(404, 'invitation unavailable')
    if row[3] == 'accepted':
        return InvitationResult(id=iid, status='accepted')
    if row[3] != 'pending' or not row[4]:
        raise HTTPException(409, 'invitation expired or revoked')
    access(conn, row[5], row[0], 'members')
    # Existing memberships require explicit administrator role changes, never an old invite.
    conn.execute('INSERT INTO memberships(org_id,subject,role) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING', (row[0], user, row[2]))
    conn.execute("UPDATE organization_invitations SET status='accepted' WHERE id=%s", (iid,))
    record(conn, row[0], user, 'invitation.accepted', iid, role=row[2])
    return InvitationResult(id=iid, status='accepted')


@router.delete('/api/v1/orgs/{org}/invitations/{invitation}', response_model=InvitationResult)
def revoke_invitation(org: str, invitation: str, *, user: User, conn: Connection):
    org, iid = identifier(org), identifier(invitation)
    access(conn, user, org, 'members')
    row = conn.execute("UPDATE organization_invitations SET status='revoked' WHERE id=%s AND org_id=%s AND status='pending' RETURNING id", (iid, org)).fetchone()
    if not row:
        raise HTTPException(404, 'pending invitation unavailable')
    record(conn, org, user, 'invitation.revoked', iid)
    return InvitationResult(id=iid, status='revoked')


class ApplicationPermissions(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    subject: str = Field(min_length=1, max_length=255)
    permissions: list[Literal['read', 'request', 'manage', 'approve']]


@router.put('/api/v1/orgs/{org}/applications/{application}/permissions', response_model=ApplicationPermissions)
def restrict_application(org: str, application: str, body: ApplicationPermissions, *, user: User, conn: Connection):
    org, application = identifier(org), identifier(application)
    access(conn, user, org, 'members')
    if not conn.execute('SELECT 1 FROM applications WHERE id=%s AND org_id=%s', (application, org)).fetchone():
        raise HTTPException(404, 'application unavailable')
    if not conn.execute('SELECT 1 FROM memberships WHERE org_id=%s AND subject=%s', (org, body.subject)).fetchone():
        raise HTTPException(422, 'organization membership required')
    conn.execute('INSERT INTO application_restrictions VALUES (%s,%s,%s) ON CONFLICT(app_id,subject) DO UPDATE SET permissions=EXCLUDED.permissions', (application, body.subject, sorted(set(body.permissions))))
    record(conn, org, user, 'application.permissions_changed', application)
    return body
