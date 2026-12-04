CREATE TABLE organization_invitations (
 id uuid PRIMARY KEY, org_id uuid NOT NULL REFERENCES organizations(id),
 subject text NOT NULL, role text NOT NULL CHECK(role IN ('developer','manager','approver','admin','organization_admin','security_engineer','auditor')),
 invited_by text NOT NULL, expires_at timestamptz NOT NULL,
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','accepted','revoked')),
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX invitations_pending ON organization_invitations(org_id,subject) WHERE status='pending';
CREATE INDEX invitations_subject ON organization_invitations(subject,status);
ALTER TABLE audit_events ADD COLUMN previous_ref text;
ALTER TABLE audit_events ADD COLUMN new_ref text;
ALTER TABLE audit_events ADD COLUMN outcome text NOT NULL DEFAULT 'success';
CREATE INDEX audit_org_event ON audit_events(org_id,event,id);
INSERT INTO appsec_schema_versions VALUES (5);

-- Optional restrictions: absent rows preserve historical organization-wide permissions.
CREATE TABLE application_restrictions (
 app_id uuid NOT NULL REFERENCES applications(id), subject text NOT NULL,
 permissions text[] NOT NULL CHECK(permissions <@ ARRAY['read','request','manage','approve']::text[]),
 PRIMARY KEY(app_id,subject)
);
