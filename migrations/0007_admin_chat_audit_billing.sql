-- Add organization-controlled chat auditing. Disabled by default.
ALTER TABLE organizations ADD COLUMN chat_audit_enabled INTEGER NOT NULL DEFAULT 0;

-- Track processed billing webhook events for idempotency.
CREATE TABLE IF NOT EXISTS billing_webhook_events (
  id TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  event_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  organization_id TEXT,
  received_at INTEGER NOT NULL,
  processed_at INTEGER,
  status TEXT NOT NULL DEFAULT 'received',
  payload_hash TEXT NOT NULL,
  UNIQUE (provider, event_id)
);

CREATE INDEX IF NOT EXISTS billing_webhook_events_org_idx
  ON billing_webhook_events(organization_id, received_at DESC);