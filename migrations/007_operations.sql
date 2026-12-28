SET search_path=easm,public;
ALTER TABLE tenants ADD COLUMN critical_days integer NOT NULL DEFAULT 7 CHECK (critical_days BETWEEN 1 AND 3650),
 ADD COLUMN high_days integer NOT NULL DEFAULT 30 CHECK (high_days BETWEEN critical_days AND 3650);
GRANT UPDATE (critical_days, high_days) ON tenants TO easm_app;

ALTER TABLE target_records DROP CONSTRAINT target_records_kind_check,
 ADD CHECK (kind IN ('family','cloud','assets','owners','tickets','rules','feed','workspace','reference','campaigns','watches'));

-- Expose only the addresses of subscribed targets to the unscoped scheduler.
CREATE FUNCTION due_watches() RETURNS TABLE(tenant text, target text)
 LANGUAGE sql SECURITY DEFINER STABLE SET search_path=easm,pg_temp AS
 $$ SELECT r.tenant, r.target FROM target_records r JOIN targets t ON t.tenant=r.tenant AND t.id=r.target
    WHERE r.kind='watches' AND t.archived_at IS NULL AND r.body->'rules' <> '{}'::jsonb
      AND r.updated_at <= now() - interval '5 minutes'
    ORDER BY r.updated_at LIMIT 50 $$;
REVOKE ALL ON FUNCTION due_watches() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION due_watches() TO easm_worker;
