CREATE TABLE IF NOT EXISTS posture_schedules (
 repo_id uuid REFERENCES repositories(id), environment text NOT NULL,
 application_id uuid NOT NULL REFERENCES applications(id), integration text NOT NULL,
 state jsonb NOT NULL, updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(repo_id,environment)
);
CREATE TABLE IF NOT EXISTS posture_observations (
 repo_id uuid, environment text, run_id text, body jsonb NOT NULL,
 PRIMARY KEY(repo_id,environment,run_id),
 FOREIGN KEY(repo_id,environment) REFERENCES posture_schedules(repo_id,environment)
);
CREATE TABLE IF NOT EXISTS posture_timeline (
 repo_id uuid, environment text, sequence integer, body jsonb NOT NULL,
 PRIMARY KEY(repo_id,environment,sequence),
 FOREIGN KEY(repo_id,environment) REFERENCES posture_schedules(repo_id,environment)
);
DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['posture_observations','posture_timeline'] LOOP
 IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname=t || '_immutable') THEN
 EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION appsec_immutable()',t || '_immutable',t);
 END IF;
 END LOOP;
END $$;
INSERT INTO appsec_schema_versions VALUES (3) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS posture_deliveries (
 integration text NOT NULL, delivery_id text NOT NULL, payload_sha256 text NOT NULL,
 received_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(integration,delivery_id)
);
