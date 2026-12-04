CREATE TABLE policy_drafts (
 id uuid PRIMARY KEY, org_id uuid NOT NULL REFERENCES organizations(id), policy_key text NOT NULL,
 revision integer NOT NULL, edit_version integer NOT NULL DEFAULT 1,
 state text NOT NULL CHECK(state IN ('draft','pending_review','approved','published','deprecated','archived')),
 author text NOT NULL, reviewer text, reviewed_digest text, publication_at timestamptz, publisher text,
 source text NOT NULL, body jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(org_id,policy_key,revision)
);
CREATE INDEX policy_drafts_org ON policy_drafts(org_id,created_at DESC,id);
CREATE INDEX policy_drafts_due ON policy_drafts(publication_at) WHERE state='approved';
CREATE TABLE policy_reviews (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, draft_id uuid NOT NULL REFERENCES policy_drafts(id),
 actor text NOT NULL, action text NOT NULL, comment text NOT NULL, digest text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE policy_publications (
 id uuid PRIMARY KEY REFERENCES policy_drafts(id), org_id uuid NOT NULL REFERENCES organizations(id),
 policy_key text NOT NULL, revision integer NOT NULL, body jsonb NOT NULL, source text NOT NULL,
 digest text NOT NULL, actor text NOT NULL, published_at timestamptz NOT NULL DEFAULT now(),
 hosted_policy_id uuid NOT NULL REFERENCES hosted_policies(id), UNIQUE(org_id,policy_key,revision)
);
CREATE INDEX policy_publications_org ON policy_publications(org_id,policy_key,revision DESC);
CREATE TABLE policy_active (
 org_id uuid NOT NULL REFERENCES organizations(id),policy_key text NOT NULL,
 publication_id uuid NOT NULL REFERENCES policy_publications(id), PRIMARY KEY(org_id,policy_key)
);
CREATE TRIGGER policy_publications_immutable BEFORE UPDATE OR DELETE ON policy_publications FOR EACH ROW EXECUTE FUNCTION appsec_immutable();
CREATE TRIGGER policy_reviews_immutable BEFORE UPDATE OR DELETE ON policy_reviews FOR EACH ROW EXECUTE FUNCTION appsec_immutable();
INSERT INTO appsec_schema_versions VALUES (6);
CREATE TABLE policy_bundles (
 org_id uuid NOT NULL REFERENCES organizations(id), digest text NOT NULL,
 body jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(org_id,digest)
);
CREATE TRIGGER policy_bundles_immutable BEFORE UPDATE OR DELETE ON policy_bundles FOR EACH ROW EXECUTE FUNCTION appsec_immutable();
CREATE FUNCTION policy_draft_content_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.org_id<>OLD.org_id OR NEW.policy_key<>OLD.policy_key OR NEW.revision<>OLD.revision OR NEW.author<>OLD.author THEN
  RAISE EXCEPTION 'policy identity is immutable';
 END IF;
 IF OLD.state<>'draft' AND (NEW.body<>OLD.body OR NEW.source<>OLD.source) THEN
  RAISE EXCEPTION 'reviewed policy content is immutable';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER policy_draft_content_guard BEFORE UPDATE ON policy_drafts FOR EACH ROW EXECUTE FUNCTION policy_draft_content_guard();
