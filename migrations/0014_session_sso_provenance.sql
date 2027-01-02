-- Record which organization and identity provider actually authenticated each SSO session.
-- Password sessions intentionally have no row, so a linked SSO identity cannot exempt a password login from MFA.

CREATE TABLE session_auth_methods (
  session_id TEXT PRIMARY KEY NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  protocol TEXT NOT NULL CHECK (protocol IN ('oidc', 'saml')),
  issuer TEXT NOT NULL CHECK (
    length(issuer) BETWEEN 1 AND 2048
    AND (
      (protocol = 'oidc' AND issuer LIKE 'https://%')
      OR (protocol = 'saml' AND issuer LIKE 'saml:%')
    )
  ),
  authenticated_at INTEGER NOT NULL
);

CREATE INDEX session_auth_methods_org_idx
  ON session_auth_methods (organization_id, session_id);

-- Only a live member session whose active organization and SSO identity match may
-- carry this authentication evidence. This prevents cross-tenant or forged provenance.
CREATE TRIGGER session_auth_methods_validate_insert
BEFORE INSERT ON session_auth_methods
WHEN NOT EXISTS (
  SELECT 1
  FROM sessions s
  JOIN organization_members m
    ON m.organization_id = NEW.organization_id
   AND m.user_id = s.user_id
  JOIN sso_identities si
    ON si.user_id = s.user_id
   AND si.organization_id = NEW.organization_id
   AND si.issuer = NEW.issuer
   AND si.disabled_at IS NULL
  WHERE s.id = NEW.session_id
    AND s.active_org_id = NEW.organization_id
)
BEGIN
  SELECT RAISE(ABORT, 'session_auth_method_tenant_mismatch');
END;

CREATE TRIGGER session_auth_methods_no_update
BEFORE UPDATE ON session_auth_methods
BEGIN
  SELECT RAISE(ABORT, 'session_auth_methods_append_only');
END;
