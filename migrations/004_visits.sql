-- When a member last looked at the executive view, so that it can say what has changed since. `before_at` is the visit
-- before this one. It belongs to the membership and ends with it. Each member reads and writes their own row only.
SET search_path=easm,public;
CREATE TABLE visits(
 tenant text NOT NULL, user_id uuid NOT NULL, seen_at timestamptz NOT NULL DEFAULT now(), before_at timestamptz,
 PRIMARY KEY (tenant, user_id), FOREIGN KEY (tenant, user_id) REFERENCES memberships(tenant, user_id) ON DELETE CASCADE);
GRANT SELECT, INSERT, UPDATE ON visits TO easm_app;
ALTER TABLE visits ENABLE ROW LEVEL SECURITY;
CREATE POLICY app_own ON visits TO easm_app
  USING (tenant = (SELECT current_tenant()) AND user_id = (SELECT current_user_id()))
  WITH CHECK (tenant = (SELECT current_tenant()) AND user_id = (SELECT current_user_id()));
