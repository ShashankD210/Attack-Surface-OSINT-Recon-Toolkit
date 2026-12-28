-- Non-human service identities are bound to one organization and one
-- least-privilege analyst user. Only token hashes are persisted.
CREATE TABLE IF NOT EXISTS service_principals (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id BIGINT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  token_hash CHAR(64) NOT NULL UNIQUE,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_used_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS service_principals_org_name
  ON service_principals(organization_id,name);
CREATE INDEX IF NOT EXISTS service_principals_org_active
  ON service_principals(organization_id,active);

-- Service principal authentication is a pre-tenant identity lookup. Application
-- roles may read only the token-hash identity rows; no plaintext token is stored.
ALTER TABLE service_principals ENABLE ROW LEVEL SECURITY;
ALTER TABLE service_principals FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS service_principal_identity_lookup ON service_principals;
CREATE POLICY service_principal_identity_lookup ON service_principals
  USING (true)
  WITH CHECK (false);
