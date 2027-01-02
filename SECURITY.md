# Security policy

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Use GitHub private vulnerability reporting if enabled, or contact the repository owner privately. Include the affected endpoint or file, non-production reproduction steps, impact, and remediation guidance. Do not send real credentials, production secrets, or customer data.

## Security model summary

- Passwords use versioned `pbkdf2-sha256-v2` with three independent random salts and three chained PBKDF2-HMAC-SHA-256 stages of 70,000 iterations each (210,000 total). Each Web Crypto call stays within Cloudflare Workers' 100,000-iteration limit. Session, reset, invitation, MFA challenge, API key, and SCIM tokens use high-entropy random values; only SHA-256 digests are stored for session, reset, invitation, API key, SCIM, and MFA recovery tokens.
- Legacy `pbkdf2-sha256` hashes with 210,000 iterations cannot run on Cloudflare Workers' PBKDF2 limit. They are rejected safely and require a password reset.
- Cookies are `HttpOnly`, `Secure`, `SameSite=Strict`, and `Path=/`, with `__Host-` names for session, MFA challenge, and OIDC state cookies.
- Cookie-authenticated state-changing API calls require an exact configured `APP_ORIGIN` and a CSRF token. Machine API keys and SCIM bearer tokens do not use cookies or CSRF; they are scoped to one organization and checked by token hash.
- Email links require a trusted configured origin and use URL fragments.
- Organization membership and permissions are checked server-side on every protected request. Cross-tenant object lookups include the organization identifier.
- Ownership transfer uses one D1 transaction with conditional role updates and a guard constraint. A concurrent member change rolls back the whole transfer.
- MFA uses TOTP (SHA-1, 30-second period, 6 digits) with replay prevention, ten one-time recovery codes, and a 15-minute step-up window for sensitive actions. TOTP secrets are encrypted with AES-256-GCM using `CREDENTIAL_ENCRYPTION_KEY`. MFA management requires step-up authentication. Owners and admins can require MFA organization-wide. When enabled, organization-scoped routes reject interactive password accounts without enabled MFA with 403 `mfaEnrollmentRequired: true`; account MFA routes stay available for enrollment. Accounts linked to an active SSO identity are treated as MFA-covered by the identity provider. API keys and monitoring ingest tokens do not use interactive MFA.
- OIDC SSO uses discovery, PKCE S256, single-use state bound to a short-lived browser cookie, nonce validation, JWKS signature verification (RS256/384/512 and ES256), exact issuer and audience checks, expiry checks, and verified-email account linking. Client secrets are encrypted at rest. Matching an existing user requires a verified email and does not overwrite a different subject already linked for the same issuer.
- Enterprise API keys use allowlisted scopes, expiry, SHA-256 hashing, rotation, revocation, and audit events. Ownership and organization-management permissions are not available to API keys.
- SCIM 2.0 provisioning uses organization-scoped bearer tokens with hashed storage, strict tenant checks on every route, and base role limits to viewer or analyst. Organization owners and admins (with step-up) can map SCIM groups to admin, analyst, or viewer. Mappings are validated, tenant-scoped, audited on creation, update, and deletion, and apply the highest mapped role to group members. SCIM mappings and SCIM token operations can never assign, remove, or change the organization owner role. When a user has no mapped group, their SCIM provisioning base role is applied.
- Security events are queued in the D1 outbox and delivered to organization SIEM webhooks with retries, exponential backoff, dead-letter state, manual retry/discard, and HMAC request signatures. Webhook URLs require HTTPS, reject credentials, query strings, fragments, non-443 ports, loopback, private IP literals, and common internal names. Redirects are rejected. Payloads contain event metadata only and pass through secret redaction.
- Audit logs are append-only. The only permitted audit-row update is clearing the actor reference to null when the user account is deleted. Audit archives are append-only, organization-scoped, size-limited, protected against overlapping windows by a unique index and insert trigger, and verified with both SHA-256 and an HMAC-SHA256 signature using `AUDIT_ARCHIVE_HMAC_KEY`.
- Chat cleanup runs on access and on the Worker schedule for every organization, including inactive users and removed members. Expired sessions, password resets, invitations, MFA challenges, OIDC states, rate-limit records, and old outbox rows are cleaned by the schedule.
- AI chat uses an optional HTTPS Cloudflare AI Gateway and falls back to Workers AI. The model receives no organization records or organization identifiers.
- The health endpoint exposes only status, service name, database availability, and timestamp.
- Internal error logs omit request bodies, credentials, emails, tokens, and error messages. Path logging replaces non-routine path segments with `:id`.
- Local backup/restore scripts use mode-0600 files and manifests, HMAC-signed manifests, atomic writes, SHA-256 checks, SQLite integrity and foreign-key checks, schema validation, and restore re-verification. They do not call Cloudflare or cover production D1.

## Scope and limitations

In scope includes authentication, session, CSRF, origin validation, role and tenant isolation, MFA, OIDC SSO, API keys, SCIM, SIEM/outbox delivery, audit archives, retention, backups, and staging readiness.

Out of scope includes provider vulnerabilities, findings requiring a user's browser or credentials, social engineering, denial-of-service volume tests, and treating deterministic assessment indicators as proof of exploitability.

Production D1 backup, point-in-time restore, live OIDC provider interoperability, live SIEM receivers, and production restore drills remain operator responsibilities. See [docs/PLATFORM_SETUP.md](docs/PLATFORM_SETUP.md) and [docs/OPERATIONS.md](docs/OPERATIONS.md).
