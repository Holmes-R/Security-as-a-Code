CREATE TABLE analytics_application_labels(application_id uuid PRIMARY KEY REFERENCES applications(id),team text NOT NULL DEFAULT '',environment text NOT NULL DEFAULT '');
CREATE TABLE analytics_templates(id uuid PRIMARY KEY,org_id uuid NOT NULL REFERENCES organizations(id),owner text NOT NULL,name text NOT NULL,filters jsonb NOT NULL,interval_hours integer CHECK(interval_hours>=1),next_run timestamptz,created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE analytics_reports(id uuid PRIMARY KEY,org_id uuid NOT NULL REFERENCES organizations(id),owner text NOT NULL,template_id uuid REFERENCES analytics_templates(id),scheduled_for timestamptz,body jsonb NOT NULL,created_at timestamptz NOT NULL DEFAULT now(),UNIQUE(template_id,scheduled_for));
CREATE INDEX analytics_reports_org ON analytics_reports(org_id,created_at DESC,id);
CREATE INDEX analytics_templates_due ON analytics_templates(next_run) WHERE next_run IS NOT NULL;
CREATE INDEX analytics_labels_team ON analytics_application_labels(team,environment,application_id);
CREATE TRIGGER analytics_reports_immutable BEFORE UPDATE OR DELETE ON analytics_reports FOR EACH ROW EXECUTE FUNCTION appsec_immutable();
INSERT INTO appsec_schema_versions VALUES (8);
