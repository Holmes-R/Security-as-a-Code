ALTER TABLE ci_credentials ADD COLUMN scopes text[] NOT NULL DEFAULT ARRAY['runs:submit'];
CREATE TABLE api_idempotency(
 org_id uuid NOT NULL REFERENCES organizations(id), actor text NOT NULL,
 key text NOT NULL, request_digest text NOT NULL, response jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(org_id,actor,key)
);
CREATE TABLE plugin_versions(
 id uuid PRIMARY KEY, org_id uuid NOT NULL REFERENCES organizations(id),
 name text NOT NULL, version text NOT NULL, digest text NOT NULL, manifest jsonb NOT NULL,
 registered_by text NOT NULL, state text NOT NULL DEFAULT 'pending',
 enabled boolean NOT NULL DEFAULT false, reviewer text,
 created_at timestamptz NOT NULL DEFAULT now(), UNIQUE(org_id,name,version),
 CHECK(state IN ('pending','approved','rejected','deprecated')),
 CHECK(NOT enabled OR state='approved')
);
CREATE INDEX plugin_org_history ON plugin_versions(org_id,created_at DESC,id);
CREATE TABLE plugin_history(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 org_id uuid NOT NULL REFERENCES organizations(id), plugin_id uuid NOT NULL REFERENCES plugin_versions(id),
 actor text NOT NULL, action text NOT NULL, digest text NOT NULL,
 comment text NOT NULL DEFAULT '', created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX plugin_history_page ON plugin_history(org_id,plugin_id,id);
CREATE TRIGGER plugin_history_immutable BEFORE UPDATE OR DELETE ON plugin_history FOR EACH ROW EXECUTE FUNCTION appsec_immutable();
CREATE FUNCTION plugin_manifest_guard() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NEW.manifest<>OLD.manifest OR NEW.digest<>OLD.digest OR NEW.org_id<>OLD.org_id OR NEW.name<>OLD.name OR NEW.version<>OLD.version OR NEW.registered_by<>OLD.registered_by THEN
 RAISE EXCEPTION 'plugin versions are immutable'; END IF; RETURN NEW; END $$;
CREATE TRIGGER plugin_manifest_guard BEFORE UPDATE ON plugin_versions FOR EACH ROW EXECUTE FUNCTION plugin_manifest_guard();
INSERT INTO appsec_schema_versions VALUES(12);
