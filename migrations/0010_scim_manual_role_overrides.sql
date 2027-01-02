-- Manual role override protection for SCIM synchronization.
-- A non-zero value means an authorized owner explicitly changed the member's
-- role; SCIM group synchronization must not overwrite that role until the
-- override is explicitly cleared.

ALTER TABLE organization_members ADD COLUMN manual_role_override INTEGER NOT NULL DEFAULT 0 CHECK (manual_role_override IN (0, 1));
ALTER TABLE organization_members ADD COLUMN role_override INTEGER NOT NULL DEFAULT 0 CHECK (role_override IN (0, 1));
ALTER TABLE organization_members ADD COLUMN manual_override INTEGER NOT NULL DEFAULT 0 CHECK (manual_override IN (0, 1));
