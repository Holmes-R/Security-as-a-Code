CREATE TABLE trusted_policy_pins (
 repo_id uuid NOT NULL REFERENCES repositories(id), pin text NOT NULL,
 environment text NOT NULL, body jsonb NOT NULL, actor text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(repo_id,pin)
);
CREATE TRIGGER trusted_policy_pins_immutable BEFORE UPDATE OR DELETE ON trusted_policy_pins FOR EACH ROW EXECUTE FUNCTION appsec_immutable();
CREATE TABLE active_policy_pins (
 repo_id uuid NOT NULL, environment text NOT NULL, pin text NOT NULL,
 PRIMARY KEY(repo_id,environment), FOREIGN KEY(repo_id,pin) REFERENCES trusted_policy_pins(repo_id,pin)
);
INSERT INTO appsec_schema_versions VALUES (14);
