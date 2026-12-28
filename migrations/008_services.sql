SET search_path=easm,public;
-- A cache: one row for each host and port, made from run_snapshots and people's answers. It may be emptied at any time
-- together with target_states, never alone: the signature there vouches for both.
CREATE TABLE services(
 tenant text NOT NULL, target text NOT NULL, host text NOT NULL,
 port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
 domain text NOT NULL, ips inet[] NOT NULL DEFAULT '{}', cname text[] NOT NULL DEFAULT '{}',
 title text NOT NULL DEFAULT '', status integer, network text,
 tls_not_after timestamptz, tls_issuer text, tls_sha256 text, tls_self_signed boolean,
 tls_state text NOT NULL DEFAULT 'unknown' CHECK (tls_state IN ('read','none','silent','unknown')),
 tech text[] NOT NULL DEFAULT '{}', categories text[] NOT NULL DEFAULT '{}',
 labels text[] NOT NULL DEFAULT '{}', tags text[] NOT NULL DEFAULT '{}',
 ownership text NOT NULL, cloud text, score integer NOT NULL DEFAULT 0, issues integer NOT NULL DEFAULT 0,
 is_new boolean NOT NULL DEFAULT false,
 present boolean NOT NULL DEFAULT true,  -- false: a scan that looked did not see it
 first_seen timestamptz NOT NULL, last_seen timestamptz NOT NULL, changed_at timestamptz,
 search text NOT NULL,  -- lower case: all that the search box looks through
 body jsonb NOT NULL,   -- the row as the page shows it. Every other column follows from it
 PRIMARY KEY (tenant, target, host, port),
 FOREIGN KEY (tenant, target) REFERENCES targets(tenant, id));
GRANT SELECT, INSERT, UPDATE, DELETE ON services TO easm_app, easm_worker;
ALTER TABLE services ENABLE ROW LEVEL SECURITY;
CREATE POLICY app_tenant ON services TO easm_app USING (tenant = (SELECT current_tenant()))
 WITH CHECK (tenant = (SELECT current_tenant()));
CREATE POLICY worker_tenant ON services TO easm_worker USING (tenant = (SELECT current_tenant()))
 WITH CHECK (tenant = (SELECT current_tenant()));
