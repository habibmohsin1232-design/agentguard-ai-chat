-- SCIM group-to-role mapping. Mappings may grant admin, analyst, or viewer;
-- the owner role is never assignable through SCIM mappings. SCIM identities
-- keep the role from their provisioning token as the fallback base role.

ALTER TABLE scim_identities ADD COLUMN base_role TEXT NOT NULL DEFAULT 'viewer' CHECK (base_role IN ('analyst', 'viewer'));

UPDATE scim_identities
SET base_role = COALESCE(
  (SELECT m.role FROM organization_members m
   WHERE m.organization_id = scim_identities.organization_id
     AND m.user_id = scim_identities.user_id
     AND m.role IN ('analyst', 'viewer')),
  'viewer'
);

CREATE TABLE scim_group_role_mappings (
  organization_id TEXT NOT NULL,
  group_id TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (organization_id, group_id),
  FOREIGN KEY (organization_id, group_id) REFERENCES scim_groups(organization_id, group_id) ON DELETE CASCADE
);
CREATE INDEX scim_group_role_mappings_org_role_idx ON scim_group_role_mappings(organization_id, role);
