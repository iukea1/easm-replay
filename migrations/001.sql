-- Dedicated database recommended. Tenant predicates in the reference CLI are not a substitute for RLS.
CREATE SCHEMA IF NOT EXISTS easm;
SET search_path=easm,public;
CREATE TABLE IF NOT EXISTS tenants(id text PRIMARY KEY, active_projection bigint);
CREATE TABLE IF NOT EXISTS pipeline_versions(id text PRIMARY KEY, configuration jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS evidence_objects(
 tenant text NOT NULL REFERENCES tenants(id), id bigint GENERATED ALWAYS AS IDENTITY, object_key text NOT NULL, version_id text,
 sha256 text NOT NULL, record_count integer NOT NULL CHECK(record_count>=0), PRIMARY KEY(tenant,id), UNIQUE(tenant,object_key));
CREATE TABLE IF NOT EXISTS projections(
 tenant text NOT NULL REFERENCES tenants(id), id bigint GENERATED ALWAYS AS IDENTITY, pipeline text NOT NULL REFERENCES pipeline_versions(id),
 status text NOT NULL CHECK(status IN ('building','ready','active','retired')), watermark bigint NOT NULL DEFAULT 0,
 PRIMARY KEY(tenant,id));
CREATE TABLE IF NOT EXISTS replay_runs(
 tenant text NOT NULL, projection bigint NOT NULL, status text NOT NULL DEFAULT 'running', checkpoint bigint NOT NULL DEFAULT 0,
 error text, PRIMARY KEY(tenant,projection), FOREIGN KEY(tenant,projection) REFERENCES projections(tenant,id));
CREATE TABLE IF NOT EXISTS observations(
 tenant text NOT NULL, projection bigint NOT NULL, id text NOT NULL, evidence_id bigint NOT NULL, seq integer NOT NULL,
 observed_at timestamptz NOT NULL, payload jsonb NOT NULL, PRIMARY KEY(tenant,projection,id),
 FOREIGN KEY(tenant,projection) REFERENCES projections(tenant,id), FOREIGN KEY(tenant,evidence_id) REFERENCES evidence_objects(tenant,id));
CREATE TABLE IF NOT EXISTS assets(
 tenant text NOT NULL, projection bigint NOT NULL, id text NOT NULL, kind text NOT NULL, canonical_key text NOT NULL,
 first_seen timestamptz NOT NULL,last_seen timestamptz NOT NULL, PRIMARY KEY(tenant,projection,id),
 UNIQUE(tenant,projection,kind,canonical_key), FOREIGN KEY(tenant,projection) REFERENCES projections(tenant,id));
CREATE TABLE IF NOT EXISTS asset_edges(
 tenant text NOT NULL,projection bigint NOT NULL,src text NOT NULL,relation text NOT NULL,dst text NOT NULL,
 first_seen timestamptz NOT NULL,last_seen timestamptz NOT NULL, PRIMARY KEY(tenant,projection,src,relation,dst),
 FOREIGN KEY(tenant,projection,src) REFERENCES assets(tenant,projection,id), FOREIGN KEY(tenant,projection,dst) REFERENCES assets(tenant,projection,id));
CREATE TABLE IF NOT EXISTS edge_evidence(
 tenant text NOT NULL,projection bigint NOT NULL,src text NOT NULL,relation text NOT NULL,dst text NOT NULL,observation text NOT NULL,
 PRIMARY KEY(tenant,projection,src,relation,dst,observation), FOREIGN KEY(tenant,projection,src,relation,dst) REFERENCES asset_edges(tenant,projection,src,relation,dst),
 FOREIGN KEY(tenant,projection,observation) REFERENCES observations(tenant,projection,id));
CREATE TABLE IF NOT EXISTS ownership_decisions(
 tenant text NOT NULL REFERENCES tenants(id),id bigint GENERATED ALWAYS AS IDENTITY,asset_id text NOT NULL,
 label text NOT NULL CHECK(label IN ('owned','not_owned','unreviewed')),actor text NOT NULL,reason text NOT NULL,
 decided_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(tenant,id));
CREATE TABLE IF NOT EXISTS quarantine(
 tenant text NOT NULL,projection bigint NOT NULL,evidence_id bigint NOT NULL,seq integer NOT NULL,reason text NOT NULL,
 PRIMARY KEY(tenant,projection,evidence_id,seq),FOREIGN KEY(tenant,projection) REFERENCES projections(tenant,id),FOREIGN KEY(tenant,evidence_id) REFERENCES evidence_objects(tenant,id));
CREATE INDEX IF NOT EXISTS obs_time ON observations(tenant,projection,observed_at);
CREATE INDEX IF NOT EXISTS edge_reverse ON asset_edges(tenant,projection,dst,relation);
CREATE INDEX IF NOT EXISTS ownership_latest ON ownership_decisions(tenant,asset_id,id DESC);
