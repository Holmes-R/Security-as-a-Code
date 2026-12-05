CREATE TABLE cloud_accounts(
 id uuid PRIMARY KEY, org_id uuid NOT NULL REFERENCES organizations(id),
 provider text NOT NULL, account text NOT NULL, owner text NOT NULL,
 environment text NOT NULL, region text NOT NULL, preferences jsonb NOT NULL,
 integration_key text, status text NOT NULL DEFAULT 'import_only', last_sync timestamptz,
 UNIQUE(org_id,provider,account,environment)
);
CREATE INDEX cloud_accounts_inventory ON cloud_accounts(org_id,environment,id);
CREATE TABLE cloud_snapshots(
 id uuid PRIMARY KEY, account_id uuid NOT NULL REFERENCES cloud_accounts(id),
 snapshot_key text NOT NULL, integrity text NOT NULL, body jsonb NOT NULL,
 actor text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(account_id,snapshot_key)
);
CREATE INDEX cloud_snapshot_history ON cloud_snapshots(account_id,created_at DESC,id);
CREATE TABLE cloud_policies(
 id uuid PRIMARY KEY, account_id uuid NOT NULL REFERENCES cloud_accounts(id),
 policy_key text NOT NULL, revision integer NOT NULL, body jsonb NOT NULL,
 actor text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(account_id,policy_key,revision)
);
CREATE TABLE cloud_evaluations(
 id uuid PRIMARY KEY, account_id uuid NOT NULL REFERENCES cloud_accounts(id),
 snapshot_id uuid NOT NULL REFERENCES cloud_snapshots(id),
 policy_id uuid NOT NULL REFERENCES cloud_policies(id),
 body jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX cloud_evaluation_history ON cloud_evaluations(account_id,created_at DESC,id);
CREATE TABLE cloud_baselines(
 id uuid PRIMARY KEY, account_id uuid NOT NULL REFERENCES cloud_accounts(id),
 evaluation_id uuid NOT NULL REFERENCES cloud_evaluations(id),
 approver text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE cloud_mappings(
 id uuid PRIMARY KEY, account_id uuid NOT NULL REFERENCES cloud_accounts(id),
 requirement_id uuid NOT NULL REFERENCES compliance_requirements(id),
 category text NOT NULL, justification text NOT NULL, reviewer text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(), UNIQUE(account_id,requirement_id,category)
);
CREATE TABLE cloud_changes(
 id uuid PRIMARY KEY, account_id uuid NOT NULL REFERENCES cloud_accounts(id),
 evaluation_id uuid NOT NULL REFERENCES cloud_evaluations(id),
 resource text NOT NULL, category text NOT NULL, requested_by text NOT NULL,
 workflow_reference text NOT NULL, state text NOT NULL DEFAULT 'pending',
 approver text, reviewed_at timestamptz, verification_id uuid REFERENCES cloud_evaluations(id),
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX cloud_changes_queue ON cloud_changes(account_id,state,created_at);
DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['cloud_snapshots','cloud_policies','cloud_evaluations','cloud_baselines','cloud_mappings'] LOOP
 EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION appsec_immutable()',t || '_immutable',t);
 END LOOP;
END $$;
INSERT INTO appsec_schema_versions VALUES(11);

CREATE FUNCTION cloud_change_guard() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NEW.account_id<>OLD.account_id OR NEW.evaluation_id<>OLD.evaluation_id OR NEW.resource<>OLD.resource OR NEW.category<>OLD.category OR NEW.requested_by<>OLD.requested_by OR NEW.workflow_reference<>OLD.workflow_reference THEN
 RAISE EXCEPTION 'approved change content is immutable'; END IF; RETURN NEW; END $$;
CREATE TRIGGER cloud_change_guard BEFORE UPDATE ON cloud_changes FOR EACH ROW EXECUTE FUNCTION cloud_change_guard();
