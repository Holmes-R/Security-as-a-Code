CREATE TABLE saas_plans(key text,revision integer,body jsonb NOT NULL,created_at timestamptz NOT NULL DEFAULT now(),PRIMARY KEY(key,revision));
CREATE TRIGGER saas_plans_immutable BEFORE UPDATE OR DELETE ON saas_plans FOR EACH ROW EXECUTE FUNCTION appsec_immutable();
CREATE TABLE saas_tenants(
 org_id uuid PRIMARY KEY REFERENCES organizations(id),lifecycle text NOT NULL DEFAULT 'active',
 plan_key text NOT NULL,plan_revision integer NOT NULL,payment_status text NOT NULL,
 trial_end timestamptz,retention_days integer NOT NULL,settings jsonb NOT NULL DEFAULT '{}',
 created_by text NOT NULL,created_at timestamptz NOT NULL DEFAULT now(),closure_requested_at timestamptz,
 subscription_id text UNIQUE,billing_sequence integer NOT NULL DEFAULT 0,
 FOREIGN KEY(plan_key,plan_revision) REFERENCES saas_plans(key,revision),
 CHECK(lifecycle IN ('active','suspended','closure_requested','closed')),
 CHECK(payment_status IN ('active','trialing','past_due','canceled'))
);
CREATE TABLE saas_workspaces(id uuid PRIMARY KEY,org_id uuid NOT NULL REFERENCES organizations(id),name text NOT NULL,UNIQUE(org_id,name));
CREATE TABLE saas_signup(subject text,key text,request_digest text NOT NULL,org_id uuid NOT NULL REFERENCES organizations(id),PRIMARY KEY(subject,key));
CREATE TABLE saas_usage(org_id uuid REFERENCES organizations(id),metric text,event_key text,period text NOT NULL,amount bigint NOT NULL CHECK(amount>=0),occurred_at timestamptz NOT NULL,PRIMARY KEY(org_id,metric,event_key));
CREATE INDEX saas_usage_period ON saas_usage(org_id,period,metric);
CREATE TRIGGER saas_usage_immutable BEFORE UPDATE OR DELETE ON saas_usage FOR EACH ROW EXECUTE FUNCTION appsec_immutable();
CREATE TABLE saas_storage(org_id uuid REFERENCES organizations(id),object_key text,bytes bigint NOT NULL CHECK(bytes>=0),PRIMARY KEY(org_id,object_key));
CREATE TABLE saas_notifications(org_id uuid REFERENCES organizations(id),period text,metric text,created_at timestamptz NOT NULL DEFAULT now(),PRIMARY KEY(org_id,period,metric));
CREATE TABLE saas_billing_commands(org_id uuid REFERENCES organizations(id),key text,request_digest text NOT NULL,result jsonb NOT NULL,created_at timestamptz NOT NULL DEFAULT now(),PRIMARY KEY(org_id,key));
CREATE TABLE saas_billing_events(id text PRIMARY KEY,org_id uuid REFERENCES organizations(id),digest text NOT NULL,body jsonb NOT NULL,applied boolean NOT NULL,created_at timestamptz NOT NULL DEFAULT now());
CREATE TRIGGER saas_billing_events_immutable BEFORE UPDATE OR DELETE ON saas_billing_events FOR EACH ROW EXECUTE FUNCTION appsec_immutable();
CREATE TABLE saas_invoices(id text PRIMARY KEY,org_id uuid NOT NULL REFERENCES organizations(id),status text NOT NULL,amount_minor bigint NOT NULL,currency text NOT NULL,updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE saas_support(id uuid PRIMARY KEY,org_id uuid NOT NULL REFERENCES organizations(id),subject text NOT NULL,category text NOT NULL,message text NOT NULL,status text NOT NULL DEFAULT 'open',response text NOT NULL DEFAULT '',created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX saas_support_org ON saas_support(org_id,created_at DESC,id);
CREATE TABLE saas_incidents(id uuid PRIMARY KEY,title text NOT NULL,status text NOT NULL,created_by text NOT NULL,created_at timestamptz NOT NULL DEFAULT now());
INSERT INTO appsec_schema_versions VALUES(13);
INSERT INTO saas_plans(key,revision,body) VALUES ('community',1,'{"key": "community", "revision": 1, "title": "Community", "trial_days": 0, "entitlements": {"applications": 3, "users": 5, "evaluations": 1000, "policy_templates": 10, "evidence_bytes": 1073741824, "frameworks": 2, "integrations": 1, "ai_requests": 0, "retention_days": 30, "enterprise_identity": false, "reports": 10, "api_requests": 100000, "integration_activity": 1000}, "price_reference": null}'::jsonb);
INSERT INTO saas_plans(key,revision,body) VALUES ('professional',1,'{"key": "professional", "revision": 1, "title": "Professional", "trial_days": 14, "entitlements": {"applications": 15, "users": 25, "evaluations": 5000, "policy_templates": 50, "evidence_bytes": 5368709120, "frameworks": 10, "integrations": 5, "ai_requests": 500, "retention_days": 150, "enterprise_identity": false, "reports": 50, "api_requests": 500000, "integration_activity": 5000}, "price_reference": null}'::jsonb);
INSERT INTO saas_plans(key,revision,body) VALUES ('business',1,'{"key": "business", "revision": 1, "title": "Business", "trial_days": 14, "entitlements": {"applications": 60, "users": 100, "evaluations": 20000, "policy_templates": 200, "evidence_bytes": 21474836480, "frameworks": 40, "integrations": 20, "ai_requests": 2000, "retention_days": 600, "enterprise_identity": true, "reports": 200, "api_requests": 2000000, "integration_activity": 20000}, "price_reference": null}'::jsonb);
INSERT INTO saas_plans(key,revision,body) VALUES ('enterprise',1,'{"key": "enterprise", "revision": 1, "title": "Enterprise", "trial_days": 14, "entitlements": {"applications": 300, "users": 500, "evaluations": 100000, "policy_templates": 1000, "evidence_bytes": 107374182400, "frameworks": 200, "integrations": 100, "ai_requests": 10000, "retention_days": 3000, "enterprise_identity": true, "reports": 1000, "api_requests": 10000000, "integration_activity": 100000}, "price_reference": null}'::jsonb);
