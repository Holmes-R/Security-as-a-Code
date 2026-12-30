-- Run with the schema owner after migrations. Provision appsec_runtime as a LOGIN separately via your secret manager.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO appsec_runtime;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO appsec_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO appsec_runtime;
GRANT INSERT ON organizations,memberships,applications,repositories,ci_credentials,hosted_runs,hosted_policies,exception_reviews,appsec_policies,appsec_evidence,appsec_runs,appsec_results,appsec_gates,posture_schedules,posture_observations,posture_timeline,posture_deliveries,audit_events,reliable_jobs,worker_heartbeats,hosted_run_summaries,operation_counters TO appsec_runtime;
GRANT UPDATE ON memberships,ci_credentials,exception_reviews,posture_schedules,reliable_jobs,worker_heartbeats,operation_counters TO appsec_runtime;
GRANT DELETE ON reliable_jobs,posture_deliveries,worker_heartbeats TO appsec_runtime;
-- No CREATE, TRUNCATE, migration-checksum writes, platform-admin grants, or immutable history/audit updates/deletes.
GRANT INSERT, UPDATE ON organization_invitations TO appsec_runtime;
GRANT INSERT, UPDATE ON application_restrictions TO appsec_runtime;
GRANT INSERT ON policy_drafts,policy_reviews,policy_publications,policy_active TO appsec_runtime;
GRANT UPDATE ON policy_drafts,policy_active TO appsec_runtime;
GRANT DELETE ON policy_active TO appsec_runtime;
GRANT INSERT ON policy_bundles TO appsec_runtime;
GRANT INSERT ON compliance_frameworks,compliance_requirements,compliance_mappings,compliance_evidence,compliance_assessments,compliance_reviews,compliance_auditors TO appsec_runtime;
GRANT UPDATE ON compliance_evidence,compliance_auditors TO appsec_runtime;
GRANT DELETE ON compliance_auditors TO appsec_runtime;
GRANT INSERT ON analytics_application_labels,analytics_templates,analytics_reports TO appsec_runtime;
GRANT UPDATE ON analytics_application_labels,analytics_templates TO appsec_runtime;
GRANT INSERT ON enterprise_integrations,enterprise_deliveries,enterprise_delivery_history TO appsec_runtime;
GRANT UPDATE ON enterprise_integrations,enterprise_deliveries TO appsec_runtime;
GRANT INSERT ON ai_organization_settings,ai_usage,ai_responses,ai_feedback TO appsec_runtime;
GRANT UPDATE ON ai_organization_settings TO appsec_runtime;

GRANT INSERT ON cloud_accounts,cloud_snapshots,cloud_policies,cloud_evaluations,cloud_baselines,cloud_mappings,cloud_changes TO appsec_runtime;
GRANT UPDATE ON cloud_accounts,cloud_changes TO appsec_runtime;

GRANT INSERT ON api_idempotency,plugin_versions,plugin_history TO appsec_runtime;
GRANT UPDATE ON plugin_versions TO appsec_runtime;

GRANT INSERT ON saas_plans,saas_tenants,saas_workspaces,saas_signup,saas_usage,saas_storage,saas_notifications,saas_billing_commands,saas_billing_events,saas_invoices,saas_support,saas_incidents TO appsec_runtime;
GRANT UPDATE ON saas_tenants,saas_invoices,saas_support TO appsec_runtime;

GRANT SELECT,INSERT ON trusted_policy_pins TO appsec_runtime;
GRANT SELECT,INSERT,UPDATE ON active_policy_pins TO appsec_runtime;
