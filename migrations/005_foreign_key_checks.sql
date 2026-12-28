-- Keep the foreign-key checks on their primary keys, also in a database without statistics.
--
-- A check looks for (tenant, projection, id). As long as the planner knows nothing about a table, an index that only
-- begins with (tenant, projection) looks just as good, and then every check reads all rows of the projection. The
-- first large scan of a new installation took a minute where it should take a second. The plan is kept for the whole
-- connection, so an ANALYZE would come too late.
--
-- The checks compare with the column's own collation, so they cannot use an index with another one. inventory.py
-- asks for it by name. Tenant IDs are plain ASCII, and what is equal does not depend on the collation.
SET search_path=easm,public;
ALTER TABLE assets DROP CONSTRAINT assets_tenant_projection_kind_canonical_key_key;
CREATE UNIQUE INDEX assets_key ON assets(tenant COLLATE "C", projection, kind, canonical_key);
DROP INDEX edge_reverse;
CREATE INDEX edge_reverse ON asset_edges(tenant COLLATE "C", projection, dst, relation);
DROP INDEX obs_time;  -- the same trap for the checks on observations, and no query ever used it
