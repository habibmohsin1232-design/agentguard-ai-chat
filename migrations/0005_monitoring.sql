-- Continuous AI agent security monitoring: organization-scoped assets,
-- sanitized observations, deduplicated incidents, incident history, and
-- configurable monitoring retention. This migration is additive.

ALTER TABLE organizations
  ADD COLUMN monitoring_retention_days INTEGER NOT NULL DEFAULT 90
  CHECK (monitoring_retention_days BETWEEN 1 AND 3650);

-- Each asset has one narrowly scoped hashed ingest credential (agm_...).
-- The plaintext token is returned only when created or rotated.
CREATE TABLE monitoring_assets (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  asset_type TEXT NOT NULL CHECK (asset_type IN ('ai_agent', 'model_endpoint', 'mcp_server', 'tool', 'application', 'other')),
  description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 500),
  environment TEXT NOT NULL DEFAULT 'production' CHECK (environment IN ('production', 'staging', 'development', 'test', 'other')),
  criticality TEXT NOT NULL DEFAULT 'medium' CHECK (criticality IN ('low', 'medium', 'high', 'critical')),
  state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'paused', 'disabled')),
  ingest_token_prefix TEXT NOT NULL CHECK (length(ingest_token_prefix) BETWEEN 1 AND 20),
  ingest_token_hash TEXT NOT NULL UNIQUE,
  ingest_token_rotated_at INTEGER,
  ingest_token_last_used_at INTEGER,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  last_seen_at INTEGER,
  security_status TEXT NOT NULL DEFAULT 'unknown' CHECK (security_status IN ('healthy', 'warning', 'critical', 'unknown')),
  last_risk_severity TEXT CHECK (last_risk_severity IS NULL OR last_risk_severity IN ('high', 'medium', 'low')),
  last_risk_score INTEGER CHECK (last_risk_score IS NULL OR last_risk_score BETWEEN 0 AND 100),
  last_outcome TEXT CHECK (last_outcome IS NULL OR last_outcome IN ('configuration_risks_found', 'inconclusive', 'no_configuration_risks_detected')),
  UNIQUE (id, organization_id)
);
CREATE INDEX monitoring_assets_org_idx ON monitoring_assets(organization_id, created_at DESC);
CREATE INDEX monitoring_assets_org_status_idx ON monitoring_assets(organization_id, security_status, last_seen_at DESC);
CREATE INDEX monitoring_assets_token_idx ON monitoring_assets(ingest_token_hash);

-- Observations store only bounded, redacted evidence and sanitized findings.
-- Raw submitted configuration is assessed in memory and is not stored.
CREATE TABLE monitoring_observations (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL,
  asset_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL CHECK (length(idempotency_key) BETWEEN 8 AND 128),
  observed_at INTEGER NOT NULL,
  received_at INTEGER NOT NULL,
  source TEXT NOT NULL CHECK (length(source) BETWEEN 1 AND 100),
  observation_type TEXT NOT NULL CHECK (observation_type IN ('configuration_snapshot', 'security_signal', 'health_check')),
  summary TEXT NOT NULL CHECK (length(summary) BETWEEN 1 AND 500),
  redacted_evidence_json TEXT NOT NULL DEFAULT '{}' CHECK (length(redacted_evidence_json) <= 16384),
  outcome TEXT NOT NULL CHECK (outcome IN ('configuration_risks_found', 'inconclusive', 'no_configuration_risks_detected')),
  severity TEXT NOT NULL CHECK (severity IN ('high', 'medium', 'low')),
  risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
  previous_severity TEXT CHECK (previous_severity IS NULL OR previous_severity IN ('high', 'medium', 'low')),
  previous_risk_score INTEGER CHECK (previous_risk_score IS NULL OR previous_risk_score BETWEEN 0 AND 100),
  risk_changed INTEGER NOT NULL DEFAULT 0 CHECK (risk_changed IN (0, 1)),
  findings_json TEXT NOT NULL DEFAULT '[]' CHECK (length(findings_json) <= 32768),
  finding_count INTEGER NOT NULL DEFAULT 0 CHECK (finding_count >= 0),
  UNIQUE (asset_id, idempotency_key),
  FOREIGN KEY (asset_id, organization_id) REFERENCES monitoring_assets(id, organization_id) ON DELETE CASCADE
);
CREATE INDEX monitoring_observations_asset_idx ON monitoring_observations(organization_id, asset_id, observed_at DESC, received_at DESC);
CREATE INDEX monitoring_observations_retention_idx ON monitoring_observations(organization_id, received_at);

CREATE TABLE monitoring_incidents (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL,
  asset_id TEXT NOT NULL,
  dedupe_key TEXT NOT NULL CHECK (length(dedupe_key) BETWEEN 1 AND 100),
  title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
  description TEXT NOT NULL CHECK (length(description) <= 1000),
  severity TEXT NOT NULL CHECK (severity IN ('high', 'medium', 'low')),
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved')),
  first_seen_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  observation_count INTEGER NOT NULL DEFAULT 1 CHECK (observation_count >= 1),
  last_observation_id TEXT REFERENCES monitoring_observations(id) ON DELETE SET NULL,
  acknowledged_at INTEGER,
  acknowledged_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  resolved_at INTEGER,
  resolved_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  FOREIGN KEY (asset_id, organization_id) REFERENCES monitoring_assets(id, organization_id) ON DELETE CASCADE
);
-- At most one active (open or acknowledged) incident exists per asset and
-- finding key. Resolved incidents remain as history.
CREATE UNIQUE INDEX monitoring_incidents_active_dedupe_idx
  ON monitoring_incidents(organization_id, asset_id, dedupe_key)
  WHERE status IN ('open', 'acknowledged');
CREATE INDEX monitoring_incidents_org_status_idx ON monitoring_incidents(organization_id, status, last_seen_at DESC);
CREATE INDEX monitoring_incidents_asset_idx ON monitoring_incidents(organization_id, asset_id, last_seen_at DESC);

CREATE TABLE monitoring_incident_history (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  incident_id TEXT NOT NULL REFERENCES monitoring_incidents(id) ON DELETE CASCADE,
  actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  action TEXT NOT NULL CHECK (action IN ('opened', 'observed', 'acknowledged', 'resolved')),
  note TEXT NOT NULL DEFAULT '' CHECK (length(note) <= 500),
  created_at INTEGER NOT NULL
);
CREATE INDEX monitoring_incident_history_incident_idx ON monitoring_incident_history(incident_id, created_at DESC);
CREATE INDEX monitoring_incident_history_org_idx ON monitoring_incident_history(organization_id, created_at DESC);
