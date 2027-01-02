-- Enterprise controls: atomic ownership transfer guard, MFA, OIDC SSO,
-- API keys, SCIM provisioning, security-event outbox, SIEM webhooks, and
-- signed, unique audit archive windows. This migration is additive.

ALTER TABLE users ADD COLUMN disabled_at INTEGER;
ALTER TABLE users ADD COLUMN last_login_at INTEGER;

ALTER TABLE sessions ADD COLUMN step_up_at INTEGER;

-- A guard row with a fixed primary key is inserted inside the ownership
-- transfer transaction. A failed precondition makes the statement abort and
-- rolls back the role updates in the same D1 batch.
CREATE TABLE organization_transfer_guards (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  organization_id TEXT NOT NULL,
  actor_user_id TEXT NOT NULL,
  target_user_id TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE user_mfa (
  user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  secret_encrypted TEXT,
  enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
  last_used_step INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE mfa_recovery_codes (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  used_at INTEGER,
  created_at INTEGER NOT NULL,
  UNIQUE (user_id, code_hash)
);
CREATE INDEX mfa_recovery_codes_user_idx ON mfa_recovery_codes(user_id, used_at);

CREATE TABLE mfa_challenges (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX mfa_challenges_expiry_idx ON mfa_challenges(expires_at);

CREATE TABLE organization_sso_configs (
  organization_id TEXT PRIMARY KEY NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  provider_name TEXT NOT NULL CHECK (length(provider_name) BETWEEN 1 AND 100),
  issuer TEXT NOT NULL,
  client_id TEXT NOT NULL,
  client_secret_encrypted TEXT NOT NULL,
  scopes TEXT NOT NULL DEFAULT 'openid profile email',
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  auto_provision INTEGER NOT NULL DEFAULT 1 CHECK (auto_provision IN (0, 1)),
  default_role TEXT NOT NULL DEFAULT 'viewer' CHECK (default_role IN ('analyst', 'viewer')),
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE oidc_login_states (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  state_hash TEXT NOT NULL UNIQUE,
  browser_hash TEXT NOT NULL,
  nonce TEXT NOT NULL,
  code_verifier_encrypted TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX oidc_login_states_expiry_idx ON oidc_login_states(expires_at);

CREATE TABLE sso_identities (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  issuer TEXT NOT NULL,
  subject TEXT NOT NULL,
  email TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_login_at INTEGER NOT NULL,
  UNIQUE (issuer, subject)
);
CREATE INDEX sso_identities_user_org_idx ON sso_identities(user_id, organization_id);

CREATE TABLE api_keys (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  key_prefix TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  scopes_json TEXT NOT NULL,
  created_by TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  rotated_at INTEGER,
  last_used_at INTEGER
);
CREATE INDEX api_keys_org_idx ON api_keys(organization_id, created_at DESC);
CREATE INDEX api_keys_hash_idx ON api_keys(token_hash);

CREATE TABLE scim_tokens (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  token_prefix TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL CHECK (role IN ('analyst', 'viewer')),
  created_by TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER,
  last_used_at INTEGER
);
CREATE INDEX scim_tokens_org_idx ON scim_tokens(organization_id, created_at DESC);

CREATE TABLE scim_identities (
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  external_id TEXT,
  user_name TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (organization_id, user_id),
  UNIQUE (organization_id, user_name)
);
CREATE INDEX scim_identities_external_idx ON scim_identities(organization_id, external_id);

-- Durable outbox rows contain only event metadata, never request bodies,
-- emails, tokens, or audit metadata payloads.
CREATE TABLE security_event_outbox (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT,
  actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  event_type TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  available_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 20),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'delivered', 'dead_letter', 'skipped')),
  last_error TEXT,
  locked_until INTEGER,
  delivered_at INTEGER,
  delivery_note TEXT
);
CREATE INDEX security_event_outbox_due_idx ON security_event_outbox(status, available_at, created_at);
CREATE INDEX security_event_outbox_org_idx ON security_event_outbox(organization_id, created_at DESC);

CREATE TABLE organization_siem_webhooks (
  organization_id TEXT PRIMARY KEY NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  url TEXT NOT NULL,
  signing_secret_encrypted TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  subscribed_events_json TEXT NOT NULL DEFAULT '["*"]',
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  last_delivery_at INTEGER,
  last_status TEXT
);

ALTER TABLE audit_archives ADD COLUMN hmac_sha256 TEXT;

CREATE UNIQUE INDEX audit_archives_org_window_idx
  ON audit_archives(organization_id, period_start, period_end);

CREATE TRIGGER audit_archives_no_overlap
BEFORE INSERT ON audit_archives
WHEN EXISTS (
  SELECT 1 FROM audit_archives
  WHERE organization_id = NEW.organization_id
    AND NEW.period_start < period_end
    AND NEW.period_end > period_start
)
BEGIN
  SELECT RAISE(ABORT, 'audit archive window overlaps an existing archive');
END;

DROP TRIGGER IF EXISTS audit_archives_no_update;
CREATE TRIGGER audit_archives_no_update
BEFORE UPDATE ON audit_archives
WHEN NEW.id IS NOT OLD.id
  OR NEW.organization_id IS NOT OLD.organization_id
  OR NEW.period_start IS NOT OLD.period_start
  OR NEW.period_end IS NOT OLD.period_end
  OR NEW.event_count IS NOT OLD.event_count
  OR NEW.digest_sha256 IS NOT OLD.digest_sha256
  OR NEW.hmac_sha256 IS NOT OLD.hmac_sha256
  OR NEW.entries_json IS NOT OLD.entries_json
  OR NEW.created_at IS NOT OLD.created_at
  OR (NEW.created_by IS NOT NULL AND NEW.created_by IS NOT OLD.created_by)
BEGIN
  SELECT RAISE(ABORT, 'audit archives are append-only');
END;
