-- Operations: per-organization chat retention and immutable audit archives.
-- This migration preserves all existing data and keeps audit events append-only.

ALTER TABLE organizations
  ADD COLUMN chat_retention_days INTEGER
  CHECK (chat_retention_days IS NULL OR chat_retention_days BETWEEN 1 AND 365);

-- Sealed audit archives are organization-scoped snapshots. They intentionally
-- have no organization foreign key so archives remain available after
-- organization deletion, matching the audit log retention policy.
CREATE TABLE audit_archives (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL,
  period_start INTEGER NOT NULL,
  period_end INTEGER NOT NULL,
  event_count INTEGER NOT NULL CHECK (event_count > 0),
  digest_sha256 TEXT NOT NULL,
  entries_json TEXT NOT NULL,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX audit_archives_org_created_idx ON audit_archives(organization_id, created_at DESC);

CREATE TRIGGER audit_archives_no_update
BEFORE UPDATE ON audit_archives
WHEN NEW.id IS NOT OLD.id
  OR NEW.organization_id IS NOT OLD.organization_id
  OR NEW.period_start IS NOT OLD.period_start
  OR NEW.period_end IS NOT OLD.period_end
  OR NEW.event_count IS NOT OLD.event_count
  OR NEW.digest_sha256 IS NOT OLD.digest_sha256
  OR NEW.entries_json IS NOT OLD.entries_json
  OR NEW.created_at IS NOT OLD.created_at
  OR (NEW.created_by IS NOT NULL AND NEW.created_by IS NOT OLD.created_by)
BEGIN
  SELECT RAISE(ABORT, 'audit archives are append-only');
END;
CREATE TRIGGER audit_archives_no_delete
BEFORE DELETE ON audit_archives
BEGIN
  SELECT RAISE(ABORT, 'audit archives are append-only');
END;
