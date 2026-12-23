-- Accounts, and tenant isolation enforced by PostgreSQL. Applied by `easm-admin migrate`, in one transaction.
--
-- Three roles:
--   the owner (EASM_ADMIN_DATABASE_URL)  migrations and `easm-admin` only; row-level security does not bind it
--   easm_app  (DATABASE_URL)             one tenant's evidence and inventory; cannot see accounts
--   easm_auth (EASM_AUTH_DATABASE_URL)   accounts, sessions and memberships; cannot see any inventory
--
-- The two restricted roles see no tenant rows until the transaction says for whom it works: easm.tenant,
-- easm.user and easm.invitation. Without a setting, a query returns nothing instead of everything.
SET search_path=easm,public;

-- Roles belong to the whole server, so another database on it may already have made them.
DO $$
DECLARE r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['easm_app','easm_auth'] LOOP
    BEGIN
      EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT', r);
    EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
    END;
  END LOOP;
END $$;

CREATE FUNCTION current_tenant() RETURNS text LANGUAGE sql STABLE
  AS $$ SELECT NULLIF(current_setting('easm.tenant', true), '') $$;
CREATE FUNCTION current_user_id() RETURNS uuid LANGUAGE sql STABLE
  AS $$ SELECT NULLIF(current_setting('easm.user', true), '')::uuid $$;
CREATE FUNCTION current_invitation() RETURNS bytea LANGUAGE sql STABLE
  AS $$ SELECT decode(NULLIF(current_setting('easm.invitation', true), ''), 'hex') $$;

-- Tenants. The id is part of evidence keys, so its form matters.
ALTER TABLE tenants ADD COLUMN name text, ADD COLUMN created_at timestamptz NOT NULL DEFAULT now();
UPDATE tenants SET name=id;
ALTER TABLE tenants ALTER COLUMN name SET NOT NULL;
ALTER TABLE tenants ADD CONSTRAINT tenants_id_form CHECK (id ~ '^[a-z0-9][a-z0-9-]{0,62}$');
-- A tenant's active projection must be its own.
ALTER TABLE tenants ADD CONSTRAINT tenants_active_projection_fkey
  FOREIGN KEY (id, active_projection) REFERENCES projections(tenant, id);
-- Evidence stays below its tenant's folder.
ALTER TABLE evidence_objects ADD CONSTRAINT evidence_key_belongs_to_tenant CHECK (
  starts_with(object_key, 'tenants/' || tenant || '/') AND object_key !~ '(^|/)\.{0,2}(/|$)' AND strpos(object_key, '\') = 0);

-- Accounts
CREATE TABLE users(
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), email text NOT NULL UNIQUE CHECK (email = lower(email) AND length(email) <= 254),
 name text NOT NULL DEFAULT '', password_hash text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), disabled_at timestamptz);
CREATE TABLE sessions(
 token_hash bytea PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 created_at timestamptz NOT NULL DEFAULT now(), last_seen_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL);
CREATE INDEX sessions_user ON sessions(user_id);
CREATE TABLE login_attempts(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(), email text NOT NULL, ip inet);
CREATE INDEX login_attempts_email ON login_attempts(email, at);
CREATE INDEX login_attempts_ip ON login_attempts(ip, at);
CREATE TABLE memberships(
 tenant text NOT NULL REFERENCES tenants(id), user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 role text NOT NULL CHECK (role IN ('owner','admin','analyst','viewer')), created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant, user_id));
CREATE INDEX memberships_user ON memberships(user_id);
CREATE TABLE invitations(
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant text NOT NULL REFERENCES tenants(id),
 email text NOT NULL CHECK (email = lower(email) AND length(email) <= 254),
 role text NOT NULL CHECK (role IN ('owner','admin','analyst','viewer')), token_hash bytea NOT NULL UNIQUE,
 invited_by text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL,
 accepted_at timestamptz, revoked_at timestamptz);
CREATE INDEX invitations_tenant ON invitations(tenant, created_at);
-- Who did what. `actor` keeps the name even if the account is deleted. tenant is null for sign-ins.
CREATE TABLE audit_log(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(), tenant text REFERENCES tenants(id),
 actor_id uuid, actor text NOT NULL, action text NOT NULL, detail jsonb NOT NULL DEFAULT '{}');
CREATE INDEX audit_log_tenant ON audit_log(tenant, id DESC);
ALTER TABLE ownership_decisions ADD COLUMN actor_id uuid;

-- What each role may do. Evidence, observations, decisions and the audit log can only be added to.
REVOKE ALL ON ALL TABLES IN SCHEMA easm FROM PUBLIC;
GRANT USAGE ON SCHEMA easm TO easm_app, easm_auth;

GRANT SELECT ON tenants TO easm_app;
GRANT UPDATE (active_projection) ON tenants TO easm_app;
GRANT SELECT, INSERT ON pipeline_versions, evidence_objects, observations, edge_evidence, quarantine, ownership_decisions, audit_log TO easm_app;
GRANT SELECT, INSERT, UPDATE ON projections, replay_runs, assets, asset_edges TO easm_app;

GRANT SELECT (id, name) ON tenants TO easm_auth;
GRANT SELECT, INSERT ON users, audit_log TO easm_auth;
GRANT UPDATE (name, password_hash) ON users TO easm_auth;
GRANT SELECT, INSERT, UPDATE, DELETE ON sessions, memberships TO easm_auth;
GRANT SELECT, INSERT, DELETE ON login_attempts TO easm_auth;
GRANT SELECT, INSERT ON invitations TO easm_auth;
GRANT UPDATE (accepted_at, revoked_at) ON invitations TO easm_auth;

-- Row-level security
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
CREATE POLICY app_tenant ON tenants TO easm_app USING (id = (SELECT current_tenant()));
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['evidence_objects','projections','replay_runs','observations','assets','asset_edges',
                           'edge_evidence','quarantine','ownership_decisions','audit_log'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY app_tenant ON %I TO easm_app USING (tenant = (SELECT current_tenant())) '
                   'WITH CHECK (tenant = (SELECT current_tenant()))', t);
  END LOOP;
END $$;

ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
CREATE POLICY auth_read ON memberships FOR SELECT TO easm_auth
  USING (tenant = (SELECT current_tenant()) OR user_id = (SELECT current_user_id()));
CREATE POLICY auth_add ON memberships FOR INSERT TO easm_auth WITH CHECK (tenant = (SELECT current_tenant()));
CREATE POLICY auth_change ON memberships FOR UPDATE TO easm_auth
  USING (tenant = (SELECT current_tenant())) WITH CHECK (tenant = (SELECT current_tenant()));
CREATE POLICY auth_remove ON memberships FOR DELETE TO easm_auth USING (tenant = (SELECT current_tenant()));

CREATE POLICY auth_names ON tenants FOR SELECT TO easm_auth USING (id = (SELECT current_tenant())
  OR id IN (SELECT tenant FROM memberships WHERE user_id = (SELECT current_user_id())));

ALTER TABLE invitations ENABLE ROW LEVEL SECURITY;
CREATE POLICY auth_read ON invitations FOR SELECT TO easm_auth
  USING (tenant = (SELECT current_tenant()) OR token_hash = (SELECT current_invitation()));
CREATE POLICY auth_add ON invitations FOR INSERT TO easm_auth WITH CHECK (tenant = (SELECT current_tenant()));
CREATE POLICY auth_change ON invitations FOR UPDATE TO easm_auth
  USING (tenant = (SELECT current_tenant())) WITH CHECK (tenant = (SELECT current_tenant()));

CREATE POLICY auth_read ON audit_log FOR SELECT TO easm_auth USING (tenant = (SELECT current_tenant()));
CREATE POLICY auth_add ON audit_log FOR INSERT TO easm_auth
  WITH CHECK (tenant IS NULL OR tenant = (SELECT current_tenant()));
