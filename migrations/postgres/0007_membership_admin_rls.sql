-- Permit verified organization admins to manage memberships in their own tenant.
-- The helper exposes only a boolean and runs with the migration owner privileges
-- so the membership lookup is not recursively restricted by the self-only policy.
CREATE OR REPLACE FUNCTION app_is_org_admin(target_org UUID)
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
SECURITY DEFINER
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
