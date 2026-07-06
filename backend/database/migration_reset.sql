-- ArmorGuard schema reset / migration.
--
-- Fixes: PGRST204 "Could not find the 'tenant_id' column of 'consent_records'"
-- The live Supabase DB has an older schema (pre multi-tenant). This drops the
-- stale tables and recreates them from backend/database/schema.sql with tenant_id.
--
-- HOW TO RUN: Supabase Dashboard -> SQL Editor -> New query -> paste this -> Run.
--
-- WARNING: DROP ... CASCADE deletes all existing rows in these tables. That is
-- intended here (the old rows are unusable under the new schema), but if you have
-- data you care about, back it up first.

DROP TABLE IF EXISTS intent_drift_events CASCADE;
DROP TABLE IF EXISTS audit_log_events   CASCADE;
DROP TABLE IF EXISTS findings           CASCADE;
DROP TABLE IF EXISTS scans              CASCADE;
DROP TABLE IF EXISTS consent_records    CASCADE;

CREATE TABLE consent_records (
  consent_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id      UUID NOT NULL,
  target_url     TEXT NOT NULL,
  operator_ip    TEXT NOT NULL,
  timestamp      TIMESTAMPTZ NOT NULL DEFAULT now(),
  acknowledged   BOOLEAN NOT NULL DEFAULT false
);

CREATE TABLE scans (
  scan_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id      UUID NOT NULL,
  target_url     TEXT NOT NULL,
  scan_mode      TEXT NOT NULL CHECK (scan_mode IN ('default', 'deep', 'custom')),
  selected_tools TEXT[],
  status         TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed')) DEFAULT 'running',
  progress       INTEGER NOT NULL DEFAULT 0,
  consent_id     UUID REFERENCES consent_records(consent_id),
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE findings (
  finding_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id      UUID NOT NULL,
  scan_id        UUID NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
  severity       TEXT NOT NULL CHECK (severity IN ('Critical', 'High', 'Medium', 'Low')),
  title          TEXT NOT NULL,
  description    TEXT NOT NULL,
  remediation    TEXT NOT NULL,
  evidence       TEXT,
  confidence     INTEGER NOT NULL DEFAULT 100 CHECK (confidence BETWEEN 0 AND 100),
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE audit_log_events (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id      UUID NOT NULL,
  scan_id        UUID NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
  event_type     TEXT NOT NULL,
  message        TEXT NOT NULL,
  metadata       JSONB,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE intent_drift_events (
  id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id            UUID NOT NULL,
  scan_id              UUID NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
  error_code           TEXT NOT NULL,
  block_reason         TEXT NOT NULL,
  drift_classification TEXT NOT NULL CHECK (drift_classification IN ('prompt_injection', 'hallucination')),
  attempted_action     TEXT NOT NULL,
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_findings_scan_id     ON findings(scan_id);
CREATE INDEX idx_audit_log_scan_id    ON audit_log_events(scan_id);
CREATE INDEX idx_drift_events_scan_id ON intent_drift_events(scan_id);
CREATE INDEX idx_scans_created_at     ON scans(created_at DESC);

-- Enable Row-Level Security on every table. These live in the `public` schema and
-- are therefore reachable via Supabase's data API (PostgREST). With RLS enabled and
-- NO policies defined, the data API denies all access by default — the only client
-- that can read/write is the backend, which uses the service_role key (service_role
-- bypasses RLS). Tenant isolation itself is enforced in application code, which
-- filters every query by tenant_id. This is a default-deny backstop, not the primary
-- control; add explicit policies here only if the frontend ever queries these tables
-- directly with the anon key.
ALTER TABLE consent_records    ENABLE ROW LEVEL SECURITY;
ALTER TABLE scans              ENABLE ROW LEVEL SECURITY;
ALTER TABLE findings           ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log_events   ENABLE ROW LEVEL SECURITY;
ALTER TABLE intent_drift_events ENABLE ROW LEVEL SECURITY;
