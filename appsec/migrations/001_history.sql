CREATE TABLE IF NOT EXISTS appsec_schema_versions(version integer PRIMARY KEY);
CREATE TABLE IF NOT EXISTS appsec_policies(id text PRIMARY KEY, body jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS appsec_evidence(id text PRIMARY KEY, body jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS appsec_runs(id text PRIMARY KEY, policy_id text NOT NULL REFERENCES appsec_policies(id), body jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS appsec_results(run_id text REFERENCES appsec_runs(id), control_id text, evidence_id text REFERENCES appsec_evidence(id), body jsonb NOT NULL, PRIMARY KEY(run_id,control_id));
CREATE TABLE IF NOT EXISTS appsec_gates(run_id text PRIMARY KEY REFERENCES appsec_runs(id), body jsonb NOT NULL);
CREATE OR REPLACE FUNCTION appsec_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'immutable appsec history'; END $$;
DO $$ DECLARE t text; BEGIN
FOREACH t IN ARRAY ARRAY['appsec_policies','appsec_evidence','appsec_runs','appsec_results','appsec_gates'] LOOP
IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = t || '_immutable') THEN
EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION appsec_immutable()', t || '_immutable', t);
END IF;
END LOOP;
END $$;
INSERT INTO appsec_schema_versions VALUES (1) ON CONFLICT DO NOTHING;
