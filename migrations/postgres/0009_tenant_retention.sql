-- Per-organization retention policy and bounded tenant-scoped cleanup.
CREATE TABLE IF NOT EXISTS organization_retention_policies (
  organization_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  scan_history_days INTEGER NOT NULL DEFAULT 365 CHECK (scan_history_days BETWEEN 1 AND 3650),
  inventory_snapshot_days INTEGER NOT NULL DEFAULT 90 CHECK (inventory_snapshot_days BETWEEN 1 AND 3650),
  legal_hold BOOLEAN NOT NULL DEFAULT FALSE,
  updated_by BIGINT REFERENCES users(id),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE organization_retention_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE organization_retention_policies FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON organization_retention_policies;
CREATE POLICY tenant_isolation ON organization_retention_policies
  USING (organization_id = NULLIF(current_setting('app.current_org_id',true),'')::uuid)
  WITH CHECK (organization_id = NULLIF(current_setting('app.current_org_id',true),'')::uuid);
CREATE INDEX IF NOT EXISTS scans_org_started_retention
  ON scans(organization_id, started_at);
CREATE INDEX IF NOT EXISTS inventory_snapshots_org_created_retention
  ON inventory_snapshots(organization_id, created_at);
