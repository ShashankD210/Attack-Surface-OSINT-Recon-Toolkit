-- Durable, tenant-isolated scan work queue with fenced leases and idempotent enqueue.
CREATE TABLE IF NOT EXISTS scan_jobs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  requested_by BIGINT NOT NULL REFERENCES users(id),
  target TEXT NOT NULL CHECK (length(btrim(target)) > 0),
  mode TEXT NOT NULL CHECK (mode IN ('passive','active')),
  payload JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(payload)='object'),
  idempotency_key TEXT NOT NULL CHECK (length(btrim(idempotency_key)) BETWEEN 1 AND 200),
  status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','leased','completed','failed','cancelled','dead')),
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 20),
  available_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  lease_owner TEXT,
  lease_token UUID,
  lease_until TIMESTAMPTZ,
  last_error TEXT,
  result JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  completed_at TIMESTAMPTZ,
  UNIQUE (organization_id,idempotency_key),
  CHECK ((status='leased') = (lease_token IS NOT NULL AND lease_until IS NOT NULL AND lease_owner IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS scan_jobs_claim_idx
  ON scan_jobs(status,available_at,created_at) WHERE status IN ('queued','leased');
CREATE INDEX IF NOT EXISTS scan_jobs_org_recent_idx
  ON scan_jobs(organization_id,created_at DESC);
ALTER TABLE scan_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_jobs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON scan_jobs;
CREATE POLICY tenant_isolation ON scan_jobs
  USING (organization_id = NULLIF(current_setting('app.current_org_id',true),'')::uuid)
  WITH CHECK (organization_id = NULLIF(current_setting('app.current_org_id',true),'')::uuid);
