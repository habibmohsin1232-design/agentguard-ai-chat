-- AgentGuard AI Security platform completion: AI asset discovery and inventory,
-- shadow AI and MCP discovery/governance, agent posture scoring, runtime content
-- inspection, workflow/transaction tracing, intent and privilege-risk analysis,
-- AI security policies, the AI security gateway boundary, incident investigation
-- and forensic evidence. This migration is strictly additive.
--
-- Every table is organization scoped. Reported content is stored redacted. No
-- table stores raw customer prompts, responses, tool payloads, or credentials.
-- Enforcement remains advisory: decisions are recorded, and blocking requires an
-- explicit customer authorization plus a recorded human approval.

ALTER TABLE organizations
  ADD COLUMN ai_security_retention_days INTEGER NOT NULL DEFAULT 180
  CHECK (ai_security_retention_days BETWEEN 1 AND 3650);

-- Discovered AI assets: agents, assistants, applications, model endpoints, MCP
-- servers, tools, copilots, repositories, browser extensions, and cloud AI
-- services. Discovery may be manual (registered) or reported by collectors.
-- Unsanctioned discovered assets are flagged as shadow AI.
CREATE TABLE ai_assets (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL CHECK (length(fingerprint) BETWEEN 1 AND 200),
  name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  asset_kind TEXT NOT NULL CHECK (asset_kind IN ('ai_agent', 'ai_assistant', 'ai_application', 'model_endpoint', 'mcp_server', 'tool', 'copilot', 'code_repository', 'browser_extension', 'cloud_ai_service', 'other')),
  vendor TEXT NOT NULL DEFAULT '' CHECK (length(vendor) <= 120),
  environment TEXT NOT NULL DEFAULT 'production' CHECK (environment IN ('production', 'staging', 'development', 'test', 'other')),
  discovery_source TEXT NOT NULL DEFAULT 'manual' CHECK (discovery_source IN ('manual', 'endpoint', 'browser', 'code_repository', 'cloud', 'network', 'integration', 'import', 'collector')),
  owner_email TEXT CHECK (owner_email IS NULL OR length(owner_email) <= 200),
  owner_name TEXT CHECK (owner_name IS NULL OR length(owner_name) <= 120),
  sanctioned INTEGER NOT NULL DEFAULT 0 CHECK (sanctioned IN (0, 1)),
  is_shadow INTEGER NOT NULL DEFAULT 0 CHECK (is_shadow IN (0, 1)),
  risk_score INTEGER NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
  risk_severity TEXT NOT NULL DEFAULT 'none' CHECK (risk_severity IN ('high', 'medium', 'low', 'none')),
  data_classes_json TEXT NOT NULL DEFAULT '[]' CHECK (length(data_classes_json) <= 8192),
  capabilities_json TEXT NOT NULL DEFAULT '[]' CHECK (length(capabilities_json) <= 8192),
  metadata_json TEXT NOT NULL DEFAULT '{}' CHECK (length(metadata_json) <= 16384),
  state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'retired')),
  first_seen_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (organization_id, fingerprint),
  UNIQUE (id, organization_id)
);
CREATE INDEX ai_assets_org_idx ON ai_assets(organization_id, last_seen_at DESC);
CREATE INDEX ai_assets_org_kind_idx ON ai_assets(organization_id, asset_kind, risk_severity);
CREATE INDEX ai_assets_org_shadow_idx ON ai_assets(organization_id, is_shadow, sanctioned);

-- Posture findings for a discovered AI asset (static scans and red teaming
-- results). One active row per asset and rule.
CREATE TABLE ai_security_findings (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL,
  asset_id TEXT NOT NULL,
  rule_id TEXT NOT NULL CHECK (length(rule_id) BETWEEN 1 AND 100),
  category TEXT NOT NULL CHECK (category IN ('posture', 'data_exposure', 'tool_risk', 'mcp', 'prompt', 'identity', 'runtime', 'intent')),
  title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
  severity TEXT NOT NULL CHECK (severity IN ('high', 'medium', 'low')),
  evidence TEXT NOT NULL DEFAULT '' CHECK (length(evidence) <= 1000),
  recommendation TEXT NOT NULL DEFAULT '' CHECK (length(recommendation) <= 1000),
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved')),
  first_seen_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (asset_id, rule_id),
  FOREIGN KEY (asset_id, organization_id) REFERENCES ai_assets(id, organization_id) ON DELETE CASCADE
);
CREATE INDEX ai_security_findings_org_idx ON ai_security_findings(organization_id, status, severity);
CREATE INDEX ai_security_findings_asset_idx ON ai_security_findings(organization_id, asset_id, last_seen_at DESC);

-- MCP server registry. Deny-by-default: an MCP server is only usable once a
-- reviewer approves it. Tool allow-lists further restrict what agents may call.
CREATE TABLE ai_mcp_servers (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  endpoint TEXT NOT NULL CHECK (length(endpoint) BETWEEN 1 AND 400),
  transport TEXT NOT NULL DEFAULT 'streamable_http' CHECK (transport IN ('stdio', 'sse', 'streamable_http', 'other')),
  approval_status TEXT NOT NULL DEFAULT 'pending' CHECK (approval_status IN ('pending', 'approved', 'denied', 'revoked')),
  auth_required INTEGER NOT NULL DEFAULT 1 CHECK (auth_required IN (0, 1)),
  tools_json TEXT NOT NULL DEFAULT '[]' CHECK (length(tools_json) <= 8192),
  approved_tools_json TEXT NOT NULL DEFAULT '[]' CHECK (length(approved_tools_json) <= 8192),
  data_classes_json TEXT NOT NULL DEFAULT '[]' CHECK (length(data_classes_json) <= 8192),
  risk_score INTEGER NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
  discovery_source TEXT NOT NULL DEFAULT 'manual' CHECK (discovery_source IN ('manual', 'code_repository', 'endpoint', 'network', 'integration', 'import', 'collector')),
  approved_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  approved_at INTEGER,
  first_seen_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (organization_id, endpoint)
);
CREATE INDEX ai_mcp_servers_org_idx ON ai_mcp_servers(organization_id, approval_status);

-- Agent workflow and transaction traces: request through reasoning, tool use,
-- and outcome. Reconstructed from reported steps for investigation.
CREATE TABLE ai_traces (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  trace_ref TEXT NOT NULL CHECK (length(trace_ref) BETWEEN 1 AND 200),
  asset_id TEXT,
  actor_type TEXT NOT NULL DEFAULT 'agent' CHECK (actor_type IN ('agent', 'user', 'service', 'unknown')),
  actor_ref TEXT CHECK (actor_ref IS NULL OR length(actor_ref) <= 200),
  intent TEXT NOT NULL DEFAULT '' CHECK (length(intent) <= 500),
  status TEXT NOT NULL DEFAULT 'completed' CHECK (status IN ('in_progress', 'completed', 'failed', 'blocked', 'unknown')),
  step_count INTEGER NOT NULL DEFAULT 0 CHECK (step_count >= 0),
  tool_call_count INTEGER NOT NULL DEFAULT 0 CHECK (tool_call_count >= 0),
  risk_score INTEGER NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
  risk_severity TEXT NOT NULL DEFAULT 'none' CHECK (risk_severity IN ('high', 'medium', 'low', 'none')),
  intent_alignment TEXT NOT NULL DEFAULT 'unknown' CHECK (intent_alignment IN ('aligned', 'drift', 'scope_expansion', 'unknown')),
  started_at INTEGER NOT NULL,
  ended_at INTEGER,
  summary TEXT NOT NULL DEFAULT '' CHECK (length(summary) <= 1000),
  metadata_json TEXT NOT NULL DEFAULT '{}' CHECK (length(metadata_json) <= 16384),
  created_at INTEGER NOT NULL,
  UNIQUE (organization_id, trace_ref),
  UNIQUE (id, organization_id)
);
CREATE INDEX ai_traces_org_idx ON ai_traces(organization_id, started_at DESC);
CREATE INDEX ai_traces_org_risk_idx ON ai_traces(organization_id, risk_severity, started_at DESC);
CREATE INDEX ai_traces_asset_idx ON ai_traces(organization_id, asset_id, started_at DESC);

CREATE TABLE ai_trace_steps (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL,
  trace_id TEXT NOT NULL,
  step_index INTEGER NOT NULL CHECK (step_index BETWEEN 0 AND 1000),
  step_type TEXT NOT NULL CHECK (step_type IN ('request', 'reasoning', 'model_call', 'retrieval', 'tool_call', 'mcp_call', 'action', 'response', 'decision')),
  name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  target TEXT NOT NULL DEFAULT '' CHECK (length(target) <= 400),
  direction TEXT NOT NULL DEFAULT 'internal' CHECK (direction IN ('inbound', 'outbound', 'internal')),
  risk_score INTEGER NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
  decision TEXT NOT NULL DEFAULT 'recorded' CHECK (decision IN ('allowed', 'recorded', 'warned', 'would_redact', 'would_block', 'blocked', 'redacted')),
  redacted_evidence_json TEXT NOT NULL DEFAULT '{}' CHECK (length(redacted_evidence_json) <= 8192),
  occurred_at INTEGER NOT NULL,
  UNIQUE (trace_id, step_index),
  FOREIGN KEY (trace_id, organization_id) REFERENCES ai_traces(id, organization_id) ON DELETE CASCADE
);
CREATE INDEX ai_trace_steps_trace_idx ON ai_trace_steps(organization_id, trace_id, step_index);

-- Runtime content inspection records for prompts, responses, tool calls, tool
-- results, MCP calls, and file uploads. Only a redacted excerpt and detections
-- are stored; the raw content is never persisted.
CREATE TABLE ai_inspections (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  asset_id TEXT,
  trace_ref TEXT CHECK (trace_ref IS NULL OR length(trace_ref) <= 200),
  idempotency_key TEXT NOT NULL CHECK (length(idempotency_key) BETWEEN 8 AND 128),
  direction TEXT NOT NULL CHECK (direction IN ('prompt', 'response', 'tool_call', 'tool_result', 'mcp_call', 'file_upload')),
  content_type TEXT NOT NULL DEFAULT 'text' CHECK (content_type IN ('text', 'json', 'markdown', 'code', 'other')),
  byte_size INTEGER NOT NULL DEFAULT 0 CHECK (byte_size >= 0),
  redacted_excerpt TEXT NOT NULL DEFAULT '' CHECK (length(redacted_excerpt) <= 2000),
  detected_categories_json TEXT NOT NULL DEFAULT '[]' CHECK (length(detected_categories_json) <= 8192),
  severity TEXT NOT NULL CHECK (severity IN ('high', 'medium', 'low', 'none')),
  risk_score INTEGER NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
  policy_decision TEXT NOT NULL DEFAULT 'recorded' CHECK (policy_decision IN ('allowed', 'recorded', 'warned', 'would_redact', 'would_block', 'blocked', 'redacted')),
  matched_policy_ids_json TEXT NOT NULL DEFAULT '[]' CHECK (length(matched_policy_ids_json) <= 4096),
  enforcement_applied INTEGER NOT NULL DEFAULT 0 CHECK (enforcement_applied IN (0, 1)),
  source TEXT NOT NULL DEFAULT 'gateway' CHECK (length(source) BETWEEN 1 AND 100),
  created_at INTEGER NOT NULL,
  UNIQUE (organization_id, idempotency_key)
);
CREATE INDEX ai_inspections_org_idx ON ai_inspections(organization_id, created_at DESC);
CREATE INDEX ai_inspections_org_sev_idx ON ai_inspections(organization_id, severity, created_at DESC);
CREATE INDEX ai_inspections_asset_idx ON ai_inspections(organization_id, asset_id, created_at DESC);

-- Enterprise AI security policies that drive inspection decisions. Enforcement
-- mode is advisory by default; a "block" mode still only records a decision
-- unless the gateway is authorized and each action is human approved.
CREATE TABLE ai_policies (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 500),
  policy_type TEXT NOT NULL CHECK (policy_type IN ('prompt_injection', 'jailbreak', 'sensitive_data', 'tool_call', 'mcp_access', 'intent', 'access', 'rate', 'custom')),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  enforcement_mode TEXT NOT NULL DEFAULT 'monitor' CHECK (enforcement_mode IN ('monitor', 'warn', 'redact', 'block')),
  severity TEXT NOT NULL DEFAULT 'medium' CHECK (severity IN ('high', 'medium', 'low')),
  rules_json TEXT NOT NULL DEFAULT '{}' CHECK (length(rules_json) <= 8192),
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (organization_id, name)
);
CREATE INDEX ai_policies_org_idx ON ai_policies(organization_id, enabled, policy_type);

-- AI security incidents with an investigation lifecycle and forensic timeline.
CREATE TABLE ai_incidents (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  dedupe_key TEXT NOT NULL CHECK (length(dedupe_key) BETWEEN 1 AND 120),
  title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
  description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
  category TEXT NOT NULL CHECK (category IN ('prompt_injection', 'jailbreak', 'data_exposure', 'tool_abuse', 'mcp_risk', 'intent_drift', 'shadow_ai', 'policy_violation', 'anomaly', 'other')),
  severity TEXT NOT NULL CHECK (severity IN ('high', 'medium', 'low')),
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'investigating', 'contained', 'resolved', 'closed')),
  asset_id TEXT,
  trace_ref TEXT CHECK (trace_ref IS NULL OR length(trace_ref) <= 200),
  risk_score INTEGER NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
  assignee_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  first_seen_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  occurrence_count INTEGER NOT NULL DEFAULT 1 CHECK (occurrence_count >= 1),
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
-- At most one active incident per organization and dedupe key. Resolved and
-- closed incidents remain as history.
CREATE UNIQUE INDEX ai_incidents_active_dedupe_idx
  ON ai_incidents(organization_id, dedupe_key)
  WHERE status IN ('open', 'investigating', 'contained');
CREATE INDEX ai_incidents_org_status_idx ON ai_incidents(organization_id, status, last_seen_at DESC);
CREATE INDEX ai_incidents_org_sev_idx ON ai_incidents(organization_id, severity, last_seen_at DESC);

CREATE TABLE ai_incident_history (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  incident_id TEXT NOT NULL REFERENCES ai_incidents(id) ON DELETE CASCADE,
  actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  action TEXT NOT NULL CHECK (action IN ('opened', 'observed', 'investigation_note', 'status_changed', 'evidence_linked', 'assigned', 'contained', 'resolved', 'closed')),
  from_status TEXT CHECK (from_status IS NULL OR from_status IN ('open', 'investigating', 'contained', 'resolved', 'closed')),
  to_status TEXT CHECK (to_status IS NULL OR to_status IN ('open', 'investigating', 'contained', 'resolved', 'closed')),
  note TEXT NOT NULL DEFAULT '' CHECK (length(note) <= 1000),
  created_at INTEGER NOT NULL
);
CREATE INDEX ai_incident_history_incident_idx ON ai_incident_history(incident_id, created_at DESC);
CREATE INDEX ai_incident_history_org_idx ON ai_incident_history(organization_id, created_at DESC);

-- AI security gateway boundary configuration. monitor is the only safe default;
-- blocking stays disabled until a customer authorizes it and each enforcement
-- action is separately approved and recorded.
CREATE TABLE ai_gateway_config (
  organization_id TEXT PRIMARY KEY NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  mode TEXT NOT NULL DEFAULT 'monitor' CHECK (mode IN ('monitor', 'enforce')),
  mcp_deny_by_default INTEGER NOT NULL DEFAULT 1 CHECK (mcp_deny_by_default IN (0, 1)),
  require_mcp_auth INTEGER NOT NULL DEFAULT 1 CHECK (require_mcp_auth IN (0, 1)),
  allow_blocking INTEGER NOT NULL DEFAULT 0 CHECK (allow_blocking IN (0, 1)),
  authorized_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  authorized_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

-- Human approval records that gate any runtime blocking, redaction, or
-- remediation action. No enforcement action is applied without an approved row.
CREATE TABLE ai_enforcement_approvals (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  action TEXT NOT NULL CHECK (action IN ('block', 'redact', 'restrict', 'quarantine', 'revoke_mcp', 'disable_asset')),
  target_type TEXT NOT NULL CHECK (target_type IN ('asset', 'trace', 'inspection', 'incident', 'mcp_server', 'policy')),
  target_id TEXT NOT NULL CHECK (length(target_id) BETWEEN 1 AND 200),
  reason TEXT NOT NULL DEFAULT '' CHECK (length(reason) <= 1000),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
  requested_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  requested_at INTEGER NOT NULL,
  decided_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  decided_at INTEGER,
  decision_note TEXT NOT NULL DEFAULT '' CHECK (length(decision_note) <= 1000),
  expires_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX ai_enforcement_approvals_org_idx ON ai_enforcement_approvals(organization_id, status, requested_at DESC);
CREATE INDEX ai_enforcement_approvals_target_idx ON ai_enforcement_approvals(organization_id, target_type, target_id);
