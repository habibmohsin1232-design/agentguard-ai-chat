-- Governance, retention, deletion, and persistent chat support.
-- This migration is additive or preserves all existing rows.

ALTER TABLE organizations
  ADD COLUMN assessment_retention_days INTEGER NOT NULL DEFAULT 365
  CHECK (assessment_retention_days BETWEEN 1 AND 3650);

-- Ownership transfer and organization deletion require owner membership changes.
-- The API enforces owner-only operations and the unique owner index remains active.
DROP TRIGGER IF EXISTS organization_owner_no_delete;
DROP TRIGGER IF EXISTS organization_owner_no_demotion;

-- Preserve assessments when their creator deletes their account.
CREATE TABLE assessments_new (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('configuration_risks_found', 'inconclusive', 'no_configuration_risks_detected')),
  severity TEXT NOT NULL CHECK (severity IN ('high', 'medium', 'low')),
  findings_json TEXT NOT NULL,
  rule_version TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
INSERT INTO assessments_new (id, organization_id, created_by, outcome, severity, findings_json, rule_version, created_at)
  SELECT id, organization_id, created_by, outcome, severity, findings_json, rule_version, created_at FROM assessments;
DROP TABLE assessments;
ALTER TABLE assessments_new RENAME TO assessments;
CREATE INDEX assessments_org_created_idx ON assessments(organization_id, created_at DESC);
CREATE INDEX assessments_org_severity_idx ON assessments(organization_id, severity, created_at DESC);

-- Preserve invitations when the inviting user deletes their account.
CREATE TABLE invitations_new (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
  invited_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  token_hash TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  accepted_at INTEGER
);
INSERT INTO invitations_new (id, organization_id, email, role, invited_by, token_hash, created_at, expires_at, accepted_at)
  SELECT id, organization_id, email, role, invited_by, token_hash, created_at, expires_at, accepted_at FROM invitations;
DROP TABLE invitations;
ALTER TABLE invitations_new RENAME TO invitations;
CREATE INDEX invitations_org_idx ON invitations(organization_id, accepted_at, expires_at);
CREATE INDEX invitations_email_idx ON invitations(email, accepted_at, expires_at);

-- Audit events remain append-only and are retained when an organization is deleted.
CREATE TABLE audit_logs_new (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT,
  actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  event_type TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL
);
INSERT INTO audit_logs_new (id, organization_id, actor_user_id, event_type, metadata_json, created_at)
  SELECT id, organization_id, actor_user_id, event_type, metadata_json, created_at FROM audit_logs;
DROP TABLE audit_logs;
ALTER TABLE audit_logs_new RENAME TO audit_logs;
CREATE INDEX audit_logs_org_created_idx ON audit_logs(organization_id, created_at DESC);
CREATE INDEX audit_logs_actor_created_idx ON audit_logs(actor_user_id, created_at DESC);
CREATE TRIGGER audit_logs_no_update
BEFORE UPDATE ON audit_logs
WHEN NEW.id IS NOT OLD.id
  OR NEW.organization_id IS NOT OLD.organization_id
  OR NEW.event_type IS NOT OLD.event_type
  OR NEW.metadata_json IS NOT OLD.metadata_json
  OR NEW.created_at IS NOT OLD.created_at
  OR (NEW.actor_user_id IS NOT NULL AND NEW.actor_user_id IS NOT OLD.actor_user_id)
BEGIN
  SELECT RAISE(ABORT, 'audit logs are append-only');
END;
CREATE TRIGGER audit_logs_no_delete
BEFORE DELETE ON audit_logs
BEGIN
  SELECT RAISE(ABORT, 'audit logs are append-only');
END;

-- Persistent AI chat conversations are owned by one user in one organization.
CREATE TABLE chat_conversations (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 120),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX chat_conversations_owner_idx ON chat_conversations(organization_id, user_id, updated_at DESC);
CREATE INDEX chat_conversations_expiry_idx ON chat_conversations(expires_at);

CREATE TABLE chat_messages (
  id TEXT PRIMARY KEY NOT NULL,
  conversation_id TEXT NOT NULL REFERENCES chat_conversations(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
  content TEXT NOT NULL CHECK (length(content) BETWEEN 1 AND 20000),
  created_at INTEGER NOT NULL
);
CREATE INDEX chat_messages_conversation_idx ON chat_messages(conversation_id, created_at ASC);
CREATE INDEX chat_messages_owner_idx ON chat_messages(organization_id, user_id, conversation_id);
