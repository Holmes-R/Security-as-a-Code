"""Transactional policy lifecycle. Published content is immutable; rollback creates a draft."""

import uuid
from datetime import UTC, datetime

from fastapi import HTTPException
from psycopg.types.json import Jsonb

from .audit import record
from .core import InputError, canonical, digest
from .policy_management import compile_policy, parse, publication_conflicts


def authorize(conn, user, org, permission):
    from .hosted import access
    conn.execute('SELECT role FROM memberships WHERE org_id=%s AND subject=%s FOR SHARE',(org,user)).fetchall()
    conn.execute('SELECT subject FROM platform_administrators WHERE subject=%s FOR SHARE',(user,)).fetchall()
    return access(conn,user,org,permission)


def create(conn, org, user, source):
    authorize(conn,user,org,'request')
    doc = parse(source)
    conn.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',(str(org)+':policy:'+doc['id'],))
    number = conn.execute('SELECT COALESCE(max(revision),0)+1 FROM policy_drafts WHERE org_id=%s AND policy_key=%s',(org,doc['id'])).fetchone()[0]
    from .policy_editor import patch_source
    source = patch_source(source,['revision'],number)['source']
    doc = parse(source)
    identity = str(uuid.uuid4())
    conn.execute("INSERT INTO policy_drafts(id,org_id,policy_key,revision,state,author,source,body) VALUES (%s,%s,%s,%s,'draft',%s,%s,%s)",(identity,org,doc['id'],number,user,source,Jsonb(doc)))
    record(conn,org,user,'policy.draft_created',identity,new_ref=digest(canonical(doc)))
    return identity


def load(conn, org, identity, lock=False):
    row = conn.execute('SELECT body,source,state,author,reviewer,reviewed_digest,edit_version,publisher,publication_at FROM policy_drafts WHERE id=%s AND org_id=%s'+(' FOR UPDATE' if lock else ''),(identity,org)).fetchone()
    if not row:
        raise HTTPException(404,'policy version unavailable')
    return dict(zip(['body','source','state','author','reviewer','reviewed_digest','edit_version','publisher','publication_at'],row,strict=True))


def save(conn, org, identity, user, source, version):
    authorize(conn,user,org,'request')
    row = load(conn,org,identity,True)
    if row['author'] != user or row['state'] != 'draft' or row['edit_version'] != version:
        raise HTTPException(409,'draft changed or is not editable by this author')
    doc = parse(source)
    if (doc['id'],doc['revision']) != (row['body']['id'],row['body']['revision']):
        raise HTTPException(422,'policy identifier and revision are immutable')
    conn.execute('UPDATE policy_drafts SET body=%s,source=%s,edit_version=edit_version+1 WHERE id=%s',(Jsonb(doc),source,identity))
    record(conn,org,user,'policy.draft_changed',identity,previous_ref=digest(canonical(row['body'])),new_ref=digest(canonical(doc)))


def transition(conn, org, identity, user, action, version, comment='', at=None):
    permission = 'approve' if action in ('approve','reject') else 'manage' if action in ('publish','deprecate','archive') else 'request'
    authorize(conn,user,org,permission)
    row = load(conn,org,identity,True)
    if row['edit_version'] != version:
        raise HTTPException(409,'policy changed; reload before review')
    expected = {'request_review':'draft','approve':'pending_review','reject':'pending_review','publish':'approved','deprecate':'published','archive':'deprecated'}
    if action not in expected or row['state'] != expected[action]:
        raise HTTPException(409,'invalid lifecycle transition')
    if action=='request_review' and row['author'] != user:
        raise HTTPException(403,'only the author may request review')
    if action in ('approve','reject') and row['author']==user:
        raise HTTPException(403,'self review prohibited')
    if action=='reject' and not comment.strip():
        raise HTTPException(422,'rejection reason required')
    fingerprint = digest(canonical(row['body']))
    state = {'request_review':'pending_review','approve':'approved','reject':'draft','publish':'published','deprecate':'deprecated','archive':'archived'}[action]
    if action=='publish':
        if row['reviewed_digest'] != fingerprint or row['reviewer']==row['author']:
            raise HTTPException(409,'review no longer matches this policy')
        authorize(conn,row['reviewer'],org,'approve')
        if at and at > datetime.now(UTC):
            conn.execute('UPDATE policy_drafts SET publication_at=%s,publisher=%s,edit_version=edit_version+1 WHERE id=%s',(at,user,identity))
            record(conn,org,user,'policy.publication_scheduled',identity,new_ref=fingerprint)
            return
        conn.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',(str(org)+':policy-publication',))
        publication_conflicts(published(conn,org),row['body'])
        # Serialize all publications of one policy key; stale concurrent approvals cannot replace a newer version.
        conn.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',(str(org)+':policy:'+row['body']['id'],))
        current = conn.execute('SELECT p.revision FROM policy_active a JOIN policy_publications p ON p.id=a.publication_id WHERE a.org_id=%s AND a.policy_key=%s',(org,row['body']['id'])).fetchone()
        if current and current[0]>=row['body']['revision']:
            raise HTTPException(409,'newer version already published; rollback requires a new version')
        hosted = str(uuid.uuid4())
        compiled = compile_policy(row['body'],row['body']['id'])
        conn.execute('INSERT INTO hosted_policies(id,org_id,created_by,body) VALUES (%s,%s,%s,%s)',(hosted,org,user,Jsonb(compiled)))
        conn.execute('INSERT INTO policy_publications(id,org_id,policy_key,revision,body,source,digest,actor,hosted_policy_id) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)',(identity,org,row['body']['id'],row['body']['revision'],Jsonb(row['body']),row['source'],fingerprint,user,hosted))
        conn.execute('INSERT INTO policy_active VALUES (%s,%s,%s) ON CONFLICT(org_id,policy_key) DO UPDATE SET publication_id=EXCLUDED.publication_id',(org,row['body']['id'],identity))
    if action in ('deprecate','archive'):
        conn.execute('DELETE FROM policy_active WHERE org_id=%s AND publication_id=%s',(org,identity))
    conn.execute('UPDATE policy_drafts SET state=%s,reviewer=%s,reviewed_digest=%s,publication_at=NULL,edit_version=edit_version+1 WHERE id=%s',
                 (state,user if action=='approve' else row['reviewer'],fingerprint if action=='approve' else row['reviewed_digest'],identity))
    conn.execute('INSERT INTO policy_reviews(draft_id,actor,action,comment,digest) VALUES (%s,%s,%s,%s,%s)',(identity,user,action,comment,fingerprint))
    record(conn,org,user,'policy.'+action,identity,previous_ref=row['state'],new_ref=state)


def published(conn, org):
    return [r[0] for r in conn.execute('SELECT p.body FROM policy_active a JOIN policy_publications p ON p.id=a.publication_id WHERE a.org_id=%s ORDER BY p.policy_key',(org,)).fetchall()]


def publish_due(conn):
    rows = conn.execute("SELECT id,org_id,publisher,edit_version FROM policy_drafts WHERE state='approved' AND publication_at<=now() ORDER BY publication_at FOR UPDATE SKIP LOCKED LIMIT 20").fetchall()
    for identity,org,actor,version in rows:
        try:
            with conn.transaction():
                transition(conn,org,str(identity),actor,'publish',version)
        except (HTTPException, InputError):
            # Keep approval and content; require explicit rescheduling after a permission/version conflict.
            conn.execute('UPDATE policy_drafts SET publication_at=NULL,edit_version=edit_version+1 WHERE id=%s',(identity,))
            record(conn,org,'service:publisher','policy.publication_blocked',identity,outcome='blocked')
