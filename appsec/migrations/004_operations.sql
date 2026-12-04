ALTER TABLE memberships DROP CONSTRAINT IF EXISTS memberships_role_check;
ALTER TABLE memberships ADD CONSTRAINT memberships_role_check CHECK (role IN ('developer','manager','approver','admin','organization_admin','security_engineer','auditor'));
CREATE TABLE IF NOT EXISTS platform_administrators(subject text PRIMARY KEY);
ALTER TABLE ci_credentials ADD COLUMN IF NOT EXISTS name text NOT NULL DEFAULT 'CI uploader';
ALTER TABLE ci_credentials ADD COLUMN IF NOT EXISTS expires_at timestamptz;
CREATE TABLE IF NOT EXISTS audit_events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, org_id uuid REFERENCES organizations(id),
 actor text NOT NULL, event text NOT NULL, resource text NOT NULL, correlation_id text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(), details jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_org_id ON audit_events(org_id,id);
DO $$ BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname='audit_events_immutable') THEN
 CREATE TRIGGER audit_events_immutable BEFORE UPDATE OR DELETE ON audit_events FOR EACH ROW EXECUTE FUNCTION appsec_immutable();
 END IF;
END $$;
CREATE TABLE IF NOT EXISTS reliable_jobs (
 id uuid PRIMARY KEY, repo_id uuid NOT NULL REFERENCES repositories(id), environment text NOT NULL,
 dedup_key text NOT NULL UNIQUE, status text NOT NULL CHECK(status IN ('queued','running','retry','succeeded','dead','cancelled')),
 attempts integer NOT NULL DEFAULT 0, max_attempts integer NOT NULL,
 available_at timestamptz NOT NULL DEFAULT now(), lease_until timestamptz, lease_token uuid,
 cancel_requested boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now(), finished_at timestamptz,
 error_code text
);
CREATE INDEX IF NOT EXISTS reliable_jobs_due ON reliable_jobs(status,available_at,lease_until);
CREATE INDEX IF NOT EXISTS reliable_jobs_repository ON reliable_jobs(repo_id,created_at DESC,id);
CREATE TABLE IF NOT EXISTS worker_heartbeats (id uuid PRIMARY KEY,last_seen timestamptz NOT NULL,active_job uuid);
CREATE INDEX IF NOT EXISTS policies_org_page ON hosted_policies(org_id,created_at DESC,id);
CREATE INDEX IF NOT EXISTS reviews_repo_page ON exception_reviews(repo_id,id);
CREATE INDEX IF NOT EXISTS runs_evaluation_order ON appsec_runs ((body->>'evaluated_at') DESC,id);
CREATE INDEX IF NOT EXISTS runs_gate_order ON appsec_runs ((body->'decision'->>'gate'),(body->>'evaluated_at') DESC,id);
CREATE TABLE IF NOT EXISTS appsec_migration_checksums(version integer PRIMARY KEY,sha256 text NOT NULL);
INSERT INTO appsec_schema_versions VALUES (4) ON CONFLICT DO NOTHING;
CREATE UNIQUE INDEX IF NOT EXISTS reliable_jobs_one_active ON reliable_jobs(repo_id,environment) WHERE status IN ('queued','running','retry','dead');
CREATE TABLE IF NOT EXISTS hosted_run_summaries (
 repo_id uuid, external_id text, evaluated_at timestamptz NOT NULL, gate text NOT NULL, commit_sha text NOT NULL,
 PRIMARY KEY(repo_id,external_id), FOREIGN KEY(repo_id,external_id) REFERENCES hosted_runs(repo_id,external_id)
);
CREATE INDEX IF NOT EXISTS summary_page ON hosted_run_summaries(repo_id,evaluated_at DESC,external_id);
CREATE INDEX IF NOT EXISTS summary_gate_page ON hosted_run_summaries(repo_id,gate,evaluated_at DESC,external_id);
INSERT INTO hosted_run_summaries SELECT h.repo_id,h.external_id,(r.body->>'evaluated_at')::timestamptz,r.body->'decision'->>'gate',r.body->'target'->>'commit'
 FROM hosted_runs h JOIN appsec_runs r ON r.id=h.history_id ON CONFLICT DO NOTHING;
CREATE OR REPLACE FUNCTION appsec_run_summary() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 INSERT INTO hosted_run_summaries SELECT NEW.repo_id,NEW.external_id,(body->>'evaluated_at')::timestamptz,body->'decision'->>'gate',body->'target'->>'commit' FROM appsec_runs WHERE id=NEW.history_id;
 RETURN NEW;
END $$;
DO $$ BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname='hosted_run_summary') THEN
 CREATE TRIGGER hosted_run_summary AFTER INSERT ON hosted_runs FOR EACH ROW EXECUTE FUNCTION appsec_run_summary();
 END IF;
END $$;
CREATE TABLE IF NOT EXISTS operation_counters(name text PRIMARY KEY,value double precision NOT NULL);
