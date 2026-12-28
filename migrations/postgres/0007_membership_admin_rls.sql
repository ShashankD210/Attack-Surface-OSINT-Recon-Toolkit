-- The security-definer policy helper must bypass RLS to avoid recursive
-- evaluation of the membership policy. Run this migration with a superuser or
-- a dedicated BYPASSRLS migration owner, never with the web application role.
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_roles
    WHERE rolname = current_user AND (rolsuper OR rolbypassrls)
  ) THEN
    RAISE EXCEPTION 'migration 0007 requires a BYPASSRLS migration owner';
  END IF;
END $$;

-- Permit verified organization admins to manage memberships in their own tenant.
-- The helper exposes only a boolean and runs with the migration owner privileges
-- so the membership lookup is not recursively restricted by the self-only policy.
CREATE OR REPLACE FUNCTION app_is_org_admin(target_org UUID)
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
SECURITY DEFINER
SET row_security = off
SET search_path = public, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM organization_memberships m
    WHERE m.organization_id = target_org
      AND m.user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint
      AND m.active = TRUE
      AND m.role = 'admin'
  );
$$;

DROP POLICY IF EXISTS membership_self_scope ON organization_memberships;
CREATE POLICY membership_self_or_org_admin ON organization_memberships
  USING (
    user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint
    OR app_is_org_admin(organization_id)
  )
  WITH CHECK (
    user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint
    OR app_is_org_admin(organization_id)
  );
