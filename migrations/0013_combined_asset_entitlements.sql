-- Enforce one organization-wide asset limit across monitoring assets and AI inventory.
-- A monitoring mirror row is linked explicitly, and is not counted twice.
-- This is additive; previously applied migrations remain unchanged.

ALTER TABLE ai_assets
  ADD COLUMN monitoring_asset_id TEXT REFERENCES monitoring_assets(id) ON DELETE SET NULL;

-- Backfill mirrors created by earlier code. The old mirror representation was
-- a reserved fingerprint, null creator, and collector discovery source.
UPDATE ai_assets
SET monitoring_asset_id = (
  SELECT m.id FROM monitoring_assets m
  WHERE m.organization_id = ai_assets.organization_id
    AND ai_assets.fingerprint = 'monitoring-asset:' || m.id
)
WHERE created_by IS NULL
  AND discovery_source = 'collector'
  AND EXISTS (
    SELECT 1 FROM monitoring_assets m
    WHERE m.organization_id = ai_assets.organization_id
      AND ai_assets.fingerprint = 'monitoring-asset:' || m.id
  );

CREATE UNIQUE INDEX ai_assets_monitoring_mirror_unique
  ON ai_assets(organization_id, monitoring_asset_id)
  WHERE monitoring_asset_id IS NOT NULL;
CREATE INDEX ai_assets_monitoring_mirror_idx
  ON ai_assets(organization_id, monitoring_asset_id);

CREATE TRIGGER ai_assets_monitoring_asset_reference_insert
BEFORE INSERT ON ai_assets
WHEN NEW.monitoring_asset_id IS NOT NULL
  AND NOT EXISTS (
    SELECT 1 FROM monitoring_assets m
    WHERE m.id = NEW.monitoring_asset_id
      AND m.organization_id = NEW.organization_id
  )
BEGIN
  SELECT RAISE(ABORT, 'tenant_mismatch:ai_assets_monitoring_asset');
END;

CREATE TRIGGER ai_assets_monitoring_asset_reference_update
BEFORE UPDATE OF organization_id, monitoring_asset_id ON ai_assets
WHEN NEW.monitoring_asset_id IS NOT NULL
  AND NOT EXISTS (
    SELECT 1 FROM monitoring_assets m
    WHERE m.id = NEW.monitoring_asset_id
      AND m.organization_id = NEW.organization_id
  )
BEGIN
  SELECT RAISE(ABORT, 'tenant_mismatch:ai_assets_monitoring_asset');
END;

DROP TRIGGER IF EXISTS monitoring_assets_asset_limit;

CREATE TRIGGER monitoring_assets_asset_limit
BEFORE INSERT ON monitoring_assets
WHEN EXISTS (
  SELECT 1 FROM organization_contracts c
  WHERE c.organization_id = NEW.organization_id
    AND c.status = 'active'
    AND NEW.created_at >= c.effective_from
    AND (c.effective_until IS NULL OR NEW.created_at <= c.effective_until)
    AND (
      (SELECT COUNT(*) FROM monitoring_assets m WHERE m.organization_id = NEW.organization_id) +
      (SELECT COUNT(*) FROM ai_assets a WHERE a.organization_id = NEW.organization_id AND a.monitoring_asset_id IS NULL)
    ) >= c.asset_limit
)
BEGIN
  SELECT RAISE(ABORT, 'entitlement_limit_exceeded');
END;

CREATE TRIGGER ai_assets_contract_active
BEFORE INSERT ON ai_assets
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

CREATE TRIGGER ai_assets_asset_limit
BEFORE INSERT ON ai_assets
WHEN NEW.monitoring_asset_id IS NULL
  AND EXISTS (
    SELECT 1 FROM organization_contracts c
    WHERE c.organization_id = NEW.organization_id
      AND c.status = 'active'
      AND NEW.created_at >= c.effective_from
      AND (c.effective_until IS NULL OR NEW.created_at <= c.effective_until)
      AND (
        (SELECT COUNT(*) FROM monitoring_assets m WHERE m.organization_id = NEW.organization_id) +
        (SELECT COUNT(*) FROM ai_assets a WHERE a.organization_id = NEW.organization_id AND a.monitoring_asset_id IS NULL)
      ) >= c.asset_limit
  )
BEGIN
  SELECT RAISE(ABORT, 'entitlement_limit_exceeded');
END;

CREATE TRIGGER ai_assets_asset_limit_update
BEFORE UPDATE OF organization_id, monitoring_asset_id ON ai_assets
WHEN NEW.monitoring_asset_id IS NULL
  AND EXISTS (
    SELECT 1 FROM organization_contracts c
    WHERE c.organization_id = NEW.organization_id
      AND c.status = 'active'
      AND NEW.updated_at >= c.effective_from
      AND (c.effective_until IS NULL OR NEW.updated_at <= c.effective_until)
      AND (
        (SELECT COUNT(*) FROM monitoring_assets m WHERE m.organization_id = NEW.organization_id) +
        (SELECT COUNT(*) FROM ai_assets a
         WHERE a.organization_id = NEW.organization_id
           AND a.id != OLD.id
           AND a.monitoring_asset_id IS NULL)
      ) >= c.asset_limit
  )
BEGIN
  SELECT RAISE(ABORT, 'entitlement_limit_exceeded');
END;
