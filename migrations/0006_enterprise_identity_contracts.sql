-- Enterprise identity and commercial controls: SAML 2.0 SSO with durable
-- replay protection, SCIM 2.0 Groups and group membership, organization
-- contracts, plan entitlements, and usage metering. This migration is additive.

CREATE TABLE organization_saml_configs (
  organization_id TEXT PRIMARY KEY NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  provider_name TEXT NOT NULL CHECK (length(provider_name) BETWEEN 1 AND 100),
  idp_entity_id TEXT NOT NULL CHECK (length(idp_entity_id) BETWEEN 1 AND 500),
  sso_url TEXT NOT NULL CHECK (length(sso_url) BETWEEN 1 AND 2048),
  idp_certificate TEXT NOT NULL CHECK (length(idp_certificate) BETWEEN 64 AND 20000),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  auto_provision INTEGER NOT NULL DEFAULT 1 CHECK (auto_provision IN (0, 1)),
  default_role TEXT NOT NULL DEFAULT 'viewer' CHECK (default_role IN ('analyst', 'viewer')),
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE saml_login_states (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  relay_state_hash TEXT NOT NULL UNIQUE,
  browser_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX saml_login_states_expiry_idx ON saml_login_states(expires_at);
CREATE INDEX saml_login_states_org_idx ON saml_login_states(organization_id);

-- Durable cache used by node-saml for InResponseTo request IDs and assertion
-- replay IDs. Keys are scoped by organization so an assertion from one IdP
-- cannot satisfy a request issued for another organization.
CREATE TABLE saml_cache (
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cache_key TEXT NOT NULL,
  value TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (organization_id, cache_key)
);
CREATE INDEX saml_cache_expiry_idx ON saml_cache(expires_at);

ALTER TABLE sso_identities ADD COLUMN disabled_at INTEGER;

CREATE TABLE scim_groups (
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  group_id TEXT NOT NULL,
  external_id TEXT,
  display_name TEXT NOT NULL CHECK (length(display_name) BETWEEN 1 AND 100),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (organization_id, group_id),
  UNIQUE (organization_id, display_name)
);
CREATE INDEX scim_groups_external_idx ON scim_groups(organization_id, external_id);
CREATE UNIQUE INDEX scim_groups_external_unique_idx ON scim_groups(organization_id, external_id) WHERE external_id IS NOT NULL;

CREATE TABLE scim_group_members (
  organization_id TEXT NOT NULL,
  group_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (organization_id, group_id, user_id),
  FOREIGN KEY (organization_id, group_id) REFERENCES scim_groups(organization_id, group_id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, user_id) REFERENCES scim_identities(organization_id, user_id) ON DELETE CASCADE
);
CREATE INDEX scim_group_members_user_idx ON scim_group_members(organization_id, user_id);

-- Enterprise-only contracts. No consumer subscription plans are represented.
-- Payment collection is external; the application does not claim a payment
-- processor connection.
CREATE TABLE organization_contracts (
  organization_id TEXT PRIMARY KEY NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  contract_reference TEXT NOT NULL CHECK (length(contract_reference) BETWEEN 1 AND 100),
  plan_code TEXT NOT NULL CHECK (plan_code IN ('enterprise_pilot', 'enterprise_standard', 'enterprise_plus')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'expired')),
  seat_limit INTEGER NOT NULL CHECK (seat_limit BETWEEN 1 AND 1000000),
  asset_limit INTEGER NOT NULL CHECK (asset_limit BETWEEN 1 AND 1000000),
  assessment_monthly_limit INTEGER NOT NULL CHECK (assessment_monthly_limit BETWEEN 1 AND 1000000000),
  observation_monthly_limit INTEGER NOT NULL CHECK (observation_monthly_limit BETWEEN 1 AND 1000000000),
  billing_contact_email TEXT,
  billing_notes TEXT NOT NULL DEFAULT '' CHECK (length(billing_notes) <= 1000),
  effective_from INTEGER NOT NULL,
  effective_until INTEGER,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  CHECK (effective_until IS NULL OR effective_until > effective_from)
);

-- Immutable usage events for monthly assessment and monitoring metering.
-- Seats and assets are measured from live rows because they are current-state
-- entitlements. Usage events are retained as billing records even when the
-- underlying assessment or observation is later purged.
CREATE TABLE organization_usage_events (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  metric TEXT NOT NULL CHECK (metric IN ('assessments', 'monitoring_observations')),
  quantity INTEGER NOT NULL DEFAULT 1 CHECK (quantity BETWEEN 1 AND 1000),
  source_id TEXT NOT NULL CHECK (length(source_id) BETWEEN 1 AND 100),
  period_start INTEGER NOT NULL,
  occurred_at INTEGER NOT NULL,
  UNIQUE (organization_id, metric, source_id)
);
CREATE INDEX organization_usage_events_period_idx
  ON organization_usage_events(organization_id, metric, period_start);

-- Entitlement enforcement is in database triggers so concurrent requests
-- cannot bypass plan limits. Organizations without a contract stay unlimited
-- for backward-compatible existing deployments; contracts opt an organization
-- into explicit enterprise limits.

CREATE TRIGGER organization_usage_events_contract_active
BEFORE INSERT ON organization_usage_events
WHEN EXISTS (
  SELECT 1 FROM organization_contracts c
  WHERE c.organization_id = NEW.organization_id
    AND (
      c.status != 'active'
      OR NEW.occurred_at < c.effective_from
      OR (c.effective_until IS NOT NULL AND NEW.occurred_at > c.effective_until)
    )
)
BEGIN
  SELECT RAISE(ABORT, 'contract_not_active');
END;

CREATE TRIGGER organization_usage_events_assessment_limit
BEFORE INSERT ON organization_usage_events
WHEN NEW.metric = 'assessments'
  AND EXISTS (
    SELECT 1 FROM organization_contracts c
    WHERE c.organization_id = NEW.organization_id
      AND c.status = 'active'
      AND NEW.occurred_at >= c.effective_from
      AND (c.effective_until IS NULL OR NEW.occurred_at <= c.effective_until)
      AND (
        SELECT COALESCE(SUM(e.quantity), 0) FROM organization_usage_events e
        WHERE e.organization_id = NEW.organization_id
          AND e.metric = 'assessments'
          AND e.period_start = NEW.period_start
      ) + NEW.quantity > c.assessment_monthly_limit
  )
BEGIN
  SELECT RAISE(ABORT, 'entitlement_limit_exceeded');
END;

CREATE TRIGGER organization_usage_events_observation_limit
BEFORE INSERT ON organization_usage_events
WHEN NEW.metric = 'monitoring_observations'
  AND EXISTS (
    SELECT 1 FROM organization_contracts c
    WHERE c.organization_id = NEW.organization_id
      AND c.status = 'active'
      AND NEW.occurred_at >= c.effective_from
      AND (c.effective_until IS NULL OR NEW.occurred_at <= c.effective_until)
      AND (
        SELECT COALESCE(SUM(e.quantity), 0) FROM organization_usage_events e
        WHERE e.organization_id = NEW.organization_id
          AND e.metric = 'monitoring_observations'
          AND e.period_start = NEW.period_start
      ) + NEW.quantity > c.observation_monthly_limit
  )
BEGIN
  SELECT RAISE(ABORT, 'entitlement_limit_exceeded');
END;

CREATE TRIGGER organization_members_contract_active
BEFORE INSERT ON organization_members
WHEN EXISTS (
  SELECT 1 FROM organization_contracts c
  WHERE c.organization_id = NEW.organization_id
    AND (
      c.status != 'active'
      OR NEW.joined_at < c.effective_from
      OR (c.effective_until IS NOT NULL AND NEW.joined_at > c.effective_until)
    )
)
BEGIN
  SELECT RAISE(ABORT, 'contract_not_active');
END;

CREATE TRIGGER organization_members_seat_limit
BEFORE INSERT ON organization_members
WHEN EXISTS (
  SELECT 1 FROM organization_contracts c
  WHERE c.organization_id = NEW.organization_id
    AND c.status = 'active'
    AND NEW.joined_at >= c.effective_from
    AND (c.effective_until IS NULL OR NEW.joined_at <= c.effective_until)
    AND (SELECT COUNT(*) FROM organization_members m WHERE m.organization_id = NEW.organization_id) >= c.seat_limit
)
BEGIN
  SELECT RAISE(ABORT, 'entitlement_limit_exceeded');
END;

CREATE TRIGGER monitoring_assets_contract_active
BEFORE INSERT ON monitoring_assets
WHEN EXISTS (
  SELECT 1 FROM organization_contracts c
  WHERE c.organization_id = NEW.organization_id
    AND (
      c.status != 'active'
      OR NEW.created_at < c.effective_from
      OR (c.effective_until IS NOT NULL AND NEW.created_at > c.effective_until)
    )
)
BEGIN
  SELECT RAISE(ABORT, 'contract_not_active');
END;

CREATE TRIGGER monitoring_assets_asset_limit
BEFORE INSERT ON monitoring_assets
WHEN EXISTS (
  SELECT 1 FROM organization_contracts c
  WHERE c.organization_id = NEW.organization_id
    AND c.status = 'active'
    AND NEW.created_at >= c.effective_from
    AND (c.effective_until IS NULL OR NEW.created_at <= c.effective_until)
    AND (SELECT COUNT(*) FROM monitoring_assets a WHERE a.organization_id = NEW.organization_id) >= c.asset_limit
)
BEGIN
  SELECT RAISE(ABORT, 'entitlement_limit_exceeded');
END;
