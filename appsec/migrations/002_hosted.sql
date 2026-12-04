CREATE TABLE IF NOT EXISTS organizations(id uuid PRIMARY KEY, name text NOT NULL);
CREATE TABLE IF NOT EXISTS memberships(org_id uuid REFERENCES organizations(id), subject text NOT NULL, role text NOT NULL CHECK(role IN ('developer','manager','approver','admin')), PRIMARY KEY(org_id,subject));
CREATE TABLE IF NOT EXISTS applications(id uuid PRIMARY KEY, org_id uuid NOT NULL REFERENCES organizations(id), name text NOT NULL, UNIQUE(org_id,name));
CREATE TABLE IF NOT EXISTS repositories(id uuid PRIMARY KEY, app_id uuid NOT NULL REFERENCES applications(id), identity text NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS ci_credentials(id uuid PRIMARY KEY, repo_id uuid NOT NULL REFERENCES repositories(id), token_hash text NOT NULL UNIQUE, revoked_at timestamptz, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS hosted_runs(repo_id uuid REFERENCES repositories(id), external_id text NOT NULL, history_id text NOT NULL UNIQUE REFERENCES appsec_runs(id), PRIMARY KEY(repo_id,external_id));
CREATE TABLE IF NOT EXISTS hosted_policies(id uuid PRIMARY KEY, org_id uuid REFERENCES organizations(id), created_by text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), body jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS exception_reviews(id uuid PRIMARY KEY, repo_id uuid REFERENCES repositories(id), requested_by text NOT NULL, body jsonb NOT NULL, status text NOT NULL CHECK(status IN ('pending','approved','rejected')), reviewed_by text, reviewed_at timestamptz);
DO $$ BEGIN
IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname='hosted_policies_immutable') THEN
CREATE TRIGGER hosted_policies_immutable BEFORE UPDATE OR DELETE ON hosted_policies FOR EACH ROW EXECUTE FUNCTION appsec_immutable();
END IF;
END $$;
INSERT INTO appsec_schema_versions VALUES (2) ON CONFLICT DO NOTHING;
CREATE INDEX IF NOT EXISTS memberships_subject ON memberships(subject);
CREATE INDEX IF NOT EXISTS applications_org ON applications(org_id);
CREATE INDEX IF NOT EXISTS repositories_app ON repositories(app_id);
CREATE INDEX IF NOT EXISTS exception_reviews_repository ON exception_reviews(repo_id);
CREATE INDEX IF NOT EXISTS hosted_policies_org ON hosted_policies(org_id);
