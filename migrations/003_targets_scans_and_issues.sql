-- Targets, permission to scan, the job queue, runs, issues and integrations. Applied by `easm-admin migrate`.
--
-- One more restricted role:
--   easm_worker (EASM_WORKER_DATABASE_URL)  runs jobs. Finds the next one through claim_job(), then works for
--                                           that tenant only, like easm_app.
-- Three kinds of tables:
--   what people decided        kept for ever, never touched by a replay
--   what scans brought         scan_runs and evidence_objects: only ever added to
--   what we make of it         keyed by projection and rebuilt by a replay (run_snapshots), or a cache (target_states)
SET search_path=easm,public;

DO $$ BEGIN
  CREATE ROLE easm_worker NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
END $$;

-- The loudest scan the operator allows this customer. An owner can ask for less, never for more.
ALTER TABLE tenants ADD COLUMN max_intensity text NOT NULL DEFAULT 'standard' CHECK (max_intensity IN ('passive','standard','full'));

-- What people decided

CREATE TABLE targets(
 tenant text NOT NULL REFERENCES tenants(id), id text NOT NULL CHECK (id ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
 description text NOT NULL DEFAULT '', kind text NOT NULL DEFAULT 'owned' CHECK (kind IN ('owned','supplier')),
 demo boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now(), archived_at timestamptz,
 PRIMARY KEY (tenant, id));
-- Each change is a new row; the newest one counts. `body` is the scope file of recon-recursion without `kind`.
CREATE TABLE scan_grants(
 tenant text NOT NULL, target text NOT NULL, id bigint GENERATED ALWAYS AS IDENTITY, body jsonb NOT NULL,
 actor text NOT NULL, actor_id uuid, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant, id), FOREIGN KEY (tenant, target) REFERENCES targets(tenant, id));
CREATE INDEX scan_grants_target ON scan_grants(tenant, target, id DESC);
-- Proof that a customer controls a domain or network. `value` is a registrable domain or a CIDR range.
CREATE TABLE scan_proofs(
 tenant text NOT NULL REFERENCES tenants(id), value text NOT NULL, token text NOT NULL, method text NOT NULL DEFAULT 'dns' CHECK (method IN ('dns','operator')),
 created_at timestamptz NOT NULL DEFAULT now(), checked_at timestamptz, verified_at timestamptz, failed_at timestamptz,
 PRIMARY KEY (tenant, value));
-- target '' stops the whole tenant.
CREATE TABLE scan_stops(
 tenant text NOT NULL REFERENCES tenants(id), target text NOT NULL DEFAULT '', actor text NOT NULL, at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant, target));
CREATE TABLE platform_stop(only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row), actor text NOT NULL, at timestamptz NOT NULL DEFAULT now());
CREATE TABLE issue_decisions(
 tenant text NOT NULL, target text NOT NULL, id bigint GENERATED ALWAYS AS IDENTITY, issue_id text NOT NULL,
 action text NOT NULL CHECK (action IN ('accept','reopen','assign','note','close')), fields jsonb NOT NULL,
 actor text NOT NULL, actor_id uuid, decided_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant, id), FOREIGN KEY (tenant, target) REFERENCES targets(tenant, id));
CREATE INDEX issue_decisions_target ON issue_decisions(tenant, target, id);
-- What recon-recursion kept in family.json, cloud.json, assets.json, owners.json, tickets.json and rules/. The audit
-- log has every change.
CREATE TABLE target_records(
 tenant text NOT NULL, target text NOT NULL, kind text NOT NULL CHECK (kind IN ('family','cloud','assets','owners','tickets','rules','feed')),
 body jsonb NOT NULL, version bigint NOT NULL DEFAULT 1, updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant, target, kind), FOREIGN KEY (tenant, target) REFERENCES targets(tenant, id));
-- Settings of other services and API keys, encrypted with EASM_SECRET_KEY. `shown` is what people may see again.
CREATE TABLE integrations(
 tenant text NOT NULL REFERENCES tenants(id), kind text NOT NULL CHECK (kind IN ('slack','splunk','elastic','jira','servicenow','github','bbot')),
 shown jsonb NOT NULL DEFAULT '{}', secret bytea NOT NULL, actor text NOT NULL, updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant, kind));

-- Work

CREATE TABLE scan_jobs(
 tenant text NOT NULL, id uuid NOT NULL DEFAULT gen_random_uuid(), target text NOT NULL, kind text NOT NULL CHECK (kind IN ('scan','verify')),
 profile text NOT NULL, issue_id text, confirmed boolean NOT NULL DEFAULT false, grant_id bigint NOT NULL,
 actor text NOT NULL, actor_id uuid, status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','done','failed','stopped')),
 created_at timestamptz NOT NULL DEFAULT now(), started_at timestamptz, ended_at timestamptz, lease_until timestamptz,
 attempt uuid, error text, run text, progress jsonb NOT NULL DEFAULT '{}',
 PRIMARY KEY (tenant, id), FOREIGN KEY (tenant, target) REFERENCES targets(tenant, id), FOREIGN KEY (tenant, grant_id) REFERENCES scan_grants(tenant, id));
CREATE UNIQUE INDEX scan_jobs_one_at_a_time ON scan_jobs(tenant, target) WHERE status IN ('queued','running');
CREATE INDEX scan_jobs_started ON scan_jobs(tenant, started_at DESC);
CREATE INDEX scan_jobs_open ON scan_jobs(created_at) WHERE status IN ('queued','running');
CREATE INDEX scan_jobs_target ON scan_jobs(tenant, target, created_at DESC);
CREATE TABLE schedules(
 tenant text NOT NULL, target text NOT NULL, profile text NOT NULL, every_hours integer NOT NULL CHECK (every_hours BETWEEN 6 AND 2160),
 next_at timestamptz NOT NULL, actor text NOT NULL, actor_id uuid, PRIMARY KEY (tenant, target),
 FOREIGN KEY (tenant, target) REFERENCES targets(tenant, id));

-- What scans brought

-- A run is one scan folder of recon-recursion: <target>.<profile>.<YYYYMMDD-HHMMSS>. Its files are evidence objects.
-- The row is written last, so a run without one is incomplete and ignored.
CREATE TABLE scan_runs(
 tenant text NOT NULL, id text NOT NULL, target text NOT NULL, purpose text NOT NULL CHECK (purpose IN ('scan','verify')),
 at timestamptz NOT NULL, manifest jsonb NOT NULL, last_evidence bigint NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant, id), FOREIGN KEY (tenant, target) REFERENCES targets(tenant, id), FOREIGN KEY (tenant, last_evidence) REFERENCES evidence_objects(tenant, id));
CREATE INDEX scan_runs_target ON scan_runs(tenant, target, at);
-- events are read by the pipeline; a file (log, picture, kit.json) is kept as it is, and `path` is its name in the run.
ALTER TABLE evidence_objects ADD COLUMN run text, ADD COLUMN path text,
 ADD COLUMN kind text NOT NULL DEFAULT 'events' CHECK (kind IN ('events','file'));
CREATE UNIQUE INDEX evidence_objects_run_path ON evidence_objects(tenant, run, path) WHERE run IS NOT NULL;

-- What we make of it

CREATE TABLE run_snapshots(
 tenant text NOT NULL, projection bigint NOT NULL, run text NOT NULL, target text NOT NULL, at timestamptz NOT NULL, body jsonb NOT NULL,
 PRIMARY KEY (tenant, projection, run), FOREIGN KEY (tenant, projection) REFERENCES projections(tenant, id), FOREIGN KEY (tenant, run) REFERENCES scan_runs(tenant, id));
CREATE INDEX run_snapshots_target ON run_snapshots(tenant, projection, target, at);
CREATE TABLE target_states(
 tenant text NOT NULL, target text NOT NULL, signature text NOT NULL, body jsonb NOT NULL, built_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant, target), FOREIGN KEY (tenant, target) REFERENCES targets(tenant, id));
-- Public lists (exploited CVEs, cloud address ranges), the same for everyone. Only easm-admin and the worker write them.
CREATE TABLE public_lists(name text PRIMARY KEY, body jsonb NOT NULL, updated_at timestamptz NOT NULL DEFAULT now());

-- The next job of any tenant, and only its address. The worker then works inside that tenant. A job whose worker went
-- silent is not started again by itself: the scan may have done half its work, so a person decides.
CREATE FUNCTION claim_job(lease interval) RETURNS TABLE(tenant text, id uuid, attempt uuid)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=easm,pg_temp AS $$
BEGIN
  UPDATE scan_jobs j SET status='failed', ended_at=now(), error='The worker stopped answering. Start the scan again.'
   WHERE j.status='running' AND j.lease_until < now();
  IF EXISTS (SELECT 1 FROM platform_stop) THEN RETURN; END IF;
  RETURN QUERY UPDATE scan_jobs j SET status='running', started_at=now(), lease_until=now() + lease, attempt=gen_random_uuid()
   WHERE (j.tenant, j.id) = (SELECT q.tenant, q.id FROM scan_jobs q WHERE q.status='queued'
     -- Tenants take turns: first who has the fewest running jobs, then whose last start is longest ago. Otherwise
     -- one customer's many targets would keep everyone else waiting.
     ORDER BY (SELECT count(*) FROM scan_jobs r WHERE r.tenant=q.tenant AND r.status='running'),
              (SELECT max(r.started_at) FROM scan_jobs r WHERE r.tenant=q.tenant) NULLS FIRST, q.created_at
     LIMIT 1 FOR UPDATE SKIP LOCKED)
   RETURNING j.tenant, j.id, j.attempt;
END $$;
-- Schedules that are due, and proofs that have to be checked again: only whose they are.
CREATE FUNCTION due_schedules() RETURNS TABLE(tenant text, target text)
 LANGUAGE sql SECURITY DEFINER STABLE SET search_path=easm,pg_temp AS
 $$ SELECT d.tenant, d.target FROM (SELECT s.*, row_number() OVER (PARTITION BY s.tenant ORDER BY s.next_at) AS turn
      FROM schedules s WHERE s.next_at <= now()) d ORDER BY d.turn, d.next_at LIMIT 100 $$;
CREATE FUNCTION due_proofs() RETURNS TABLE(tenant text, value text)
 LANGUAGE sql SECURITY DEFINER STABLE SET search_path=easm,pg_temp AS
 $$ SELECT d.tenant, d.value FROM (SELECT p.*, row_number() OVER (PARTITION BY p.tenant ORDER BY p.checked_at) AS turn
      FROM scan_proofs p WHERE p.method='dns' AND p.verified_at IS NOT NULL AND p.checked_at < now() - interval '1 day') d
    ORDER BY d.turn, d.checked_at LIMIT 100 $$;
-- The role someone has now in the current tenant, or null. Otherwise a job or schedule would outlive its person.
CREATE FUNCTION member_role(person uuid) RETURNS text
 LANGUAGE sql SECURITY DEFINER STABLE SET search_path=easm,pg_temp AS
 $$ SELECT m.role FROM memberships m JOIN users u ON u.id=m.user_id
    WHERE m.tenant=current_tenant() AND m.user_id=person AND u.disabled_at IS NULL $$;
REVOKE ALL ON FUNCTION claim_job(interval), due_schedules(), due_proofs(), member_role(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_job(interval), due_schedules(), due_proofs(), member_role(uuid) TO easm_worker;

-- Grants. easm_app is the web service and the command line, easm_worker runs the jobs.
GRANT USAGE ON SCHEMA easm TO easm_worker;
GRANT SELECT ON tenants, platform_stop TO easm_worker;
GRANT SELECT ON platform_stop TO easm_app;
GRANT UPDATE (active_projection) ON tenants TO easm_worker;
GRANT SELECT, INSERT ON pipeline_versions, evidence_objects, observations, edge_evidence, quarantine, audit_log TO easm_worker;
GRANT SELECT, INSERT, UPDATE ON projections, replay_runs, assets, asset_edges TO easm_worker;
GRANT SELECT ON ownership_decisions, targets, scan_grants, scan_stops, issue_decisions, integrations TO easm_worker;
GRANT SELECT, INSERT ON scan_runs, run_snapshots TO easm_worker, easm_app;
GRANT SELECT, INSERT, UPDATE ON target_records, target_states TO easm_worker, easm_app;
GRANT SELECT, INSERT, UPDATE ON scan_proofs TO easm_app;
GRANT SELECT, UPDATE (checked_at, verified_at, failed_at) ON scan_proofs TO easm_worker;
GRANT SELECT, INSERT, UPDATE ON public_lists TO easm_worker;
GRANT SELECT ON public_lists TO easm_app;
GRANT SELECT, INSERT, UPDATE ON scan_jobs TO easm_worker, easm_app;
GRANT SELECT, UPDATE ON schedules TO easm_worker;
GRANT SELECT, INSERT ON scan_grants, issue_decisions TO easm_app;
GRANT SELECT, INSERT ON targets TO easm_app;
GRANT UPDATE (description, archived_at) ON targets TO easm_app;
GRANT SELECT, INSERT, DELETE ON scan_stops TO easm_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON integrations, schedules TO easm_app;

-- Row-level security: everything with a tenant, for both roles
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['targets','scan_grants','scan_proofs','scan_stops','issue_decisions','target_records','integrations',
                           'scan_jobs','schedules','scan_runs','run_snapshots','target_states'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY app_tenant ON %I TO easm_app USING (tenant = (SELECT current_tenant())) '
                   'WITH CHECK (tenant = (SELECT current_tenant()))', t);
    EXECUTE format('CREATE POLICY worker_tenant ON %I TO easm_worker USING (tenant = (SELECT current_tenant())) '
                   'WITH CHECK (tenant = (SELECT current_tenant()))', t);
  END LOOP;
  FOREACH t IN ARRAY ARRAY['evidence_objects','projections','replay_runs','observations','assets','asset_edges',
                           'edge_evidence','quarantine','ownership_decisions','audit_log'] LOOP
    EXECUTE format('CREATE POLICY worker_tenant ON %I TO easm_worker USING (tenant = (SELECT current_tenant())) '
                   'WITH CHECK (tenant = (SELECT current_tenant()))', t);
  END LOOP;
END $$;
CREATE POLICY worker_tenant ON tenants TO easm_worker USING (id = (SELECT current_tenant()));
-- An operator approves a proof, not a customer: the service can only store what DNS answered.
CREATE POLICY app_no_operator ON scan_proofs AS RESTRICTIVE FOR INSERT TO easm_app WITH CHECK (method = 'dns');
CREATE POLICY app_no_operator_change ON scan_proofs AS RESTRICTIVE FOR UPDATE TO easm_app USING (method = 'dns') WITH CHECK (method = 'dns');
