-- Enforce one organization-wide asset limit across monitoring assets and AI inventory.
-- Monitoring mirror rows in ai_assets represent an existing monitoring_assets row,
-- so they are excluded from the combined count to prevent double billing.
-- This is additive; previously applied migrations remain unchanged.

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
      (SELECT COUNT(*) FROM ai_assets a
       WHERE a.organization_id = NEW.organization_id
         AND NOT EXISTS (
           SELECT 1 FROM monitoring_assets mirror
           WHERE mirror.organization_id = a.organization_id
             AND a.fingerprint = 'monitoring-asset:' || mirror.id
         ))
    ) >= c.asset_limit
)
BEGIN
  SELECT RAISE(ABORT, 'entitlement_limit_exceeded');
END;

-- Only monitoring ingest may create a mirror row, and only for a real
-- monitoring asset in the same organization.
CREATE TRIGGER ai_assets_monitoring_mirror_guard_insert
BEFORE INSERT ON ai_assets
WHEN NEW.fingerprint LIKE 'monitoring-asset:%'
  AND NOT (
    NEW.created_by IS NULL
    AND NEW.discovery_source = 'collector'
    AND EXISTS (
      SELECT 1 FROM monitoring_assets m
      WHERE m.organization_id = NEW.organization_id
        AND NEW.fingerprint = 'monitoring-asset:' || m.id
    )
  )
BEGIN
  SELECT RAISE(ABORT, 'invalid_monitoring_mirror');
END;

CREATE TRIGGER ai_assets_monitoring_mirror_guard_update
BEFORE UPDATE OF organization_id, fingerprint, created_by, discovery_source ON ai_assets
WHEN NEW.fingerprint LIKE 'monitoring-asset:%'
  AND NOT (
    NEW.created_by IS NULL
    AND NEW.discovery_source = 'collector'
    AND EXISTS (
      SELECT 1 FROM monitoring_assets m
      WHERE m.organization_id = NEW.organization_id
        AND NEW.fingerprint = 'monitoring-asset:' || m.id
    )
  )
BEGIN
  SELECT RAISE(ABORT, 'invalid_monitoring_mirror');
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
WHEN NEW.fingerprint NOT LIKE 'monitoring-asset:%'
  AND EXISTS (
    SELECT 1 FROM organization_contracts c
    WHERE c.organization_id = NEW.organization_id
      AND c.status = 'active'
      AND NEW.created_at >= c.effective_from
      AND (c.effective_until IS NULL OR NEW.created_at <= c.effective_until)
      AND (
        (SELECT COUNT(*) FROM monitoring_assets m WHERE m.organization_id = NEW.organization_id) +
        (SELECT COUNT(*) FROM ai_assets a
         WHERE a.organization_id = NEW.organization_id
           AND NOT EXISTS (
             SELECT 1 FROM monitoring_assets mirror
             WHERE mirror.organization_id = a.organization_id
               AND a.fingerprint = 'monitoring-asset:' || mirror.id
           ))
      ) >= c.asset_limit
  )
BEGIN
  SELECT RAISE(ABORT, 'entitlement_limit_exceeded');
END;

CREATE TRIGGER ai_assets_asset_limit_update
BEFORE UPDATE OF organization_id, fingerprint, created_by, discovery_source ON ai_assets
WHEN NEW.fingerprint NOT LIKE 'monitoring-asset:%'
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
           AND NOT EXISTS (
             SELECT 1 FROM monitoring_assets mirror
             WHERE mirror.organization_id = a.organization_id
               AND a.fingerprint = 'monitoring-asset:' || mirror.id
           ))
      ) >= c.asset_limit
  )
BEGIN
  SELECT RAISE(ABORT, 'entitlement_limit_exceeded');
END;
