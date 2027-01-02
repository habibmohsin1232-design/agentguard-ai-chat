# AgentGuard Global

AgentGuard Global is a Cloudflare Workers platform for read-only AI-agent security assessments, organization-scoped reports, and defensive AI security guidance. It uses Cloudflare D1, Workers AI, and optional Cloudflare AI Gateway. Assessment configuration is analyzed in memory; only sanitized findings and summaries are persisted.

**Production release gate:** use [the Production Launch Runbook](docs/PRODUCTION_RUNBOOK.md) before provisioning or deploying any live environment. This repository does not contain a production D1 identifier or production secrets, and the runbook's remote checks must pass before release.

## Implemented platform features

- Email/password accounts with PBKDF2-HMAC-SHA-256 password hashes and hashed session, reset, invitation, MFA challenge, API key, and SCIM tokens. Secure `__Host-` cookies with `HttpOnly`, `Secure`, `SameSite=Strict`, and `Path=/`.
- Fail-closed same-origin and CSRF checks for cookie-authenticated state changes. Exact canonical `APP_ORIGIN`; plain HTTP is accepted only for loopback development.
- Organizations, memberships, and server-side roles for owners, admins, analysts, and viewers. Queries are scoped by organization and user identifiers.
- Atomic ownership transfer with conditional updates and a database guard. A concurrent member change rolls back the whole transfer.
- Account security: TOTP MFA with encrypted secrets, one-time recovery codes, replay protection, 15-minute step-up authentication, session listing/revocation, password change, export, and deletion. Owners and admins can set `requireMfa` on an organization. Password accounts without MFA are blocked from organization-scoped routes until they enroll MFA; accounts linked to an active SSO identity delegate MFA to the identity provider.
- OIDC SSO with discovery, PKCE S256, single-use state bound to a browser cookie, nonce, JWKS signature verification, exact issuer/audience checks, and verified-email account linking. Client secrets are encrypted at rest.
- Enterprise API keys with allowlisted scopes, expiry, hashing, rotation, revocation, rate limiting, and audit events.
- SCIM 2.0 user provisioning (`/scim/v2/:organizationId/Users`) with organization-scoped bearer tokens, hashed storage, pagination, filters, create/read/update/patch/delete, owner protection, bulk operations, and `application/json` or `application/scim+json` request bodies. Re-provisioning a previously deleted SCIM user clears the disabled state.
- SAML 2.0 SSO with signed assertions, durable request and replay protection, metadata, auto-provisioning, and seat entitlement checks.
- SCIM 2.0 Groups (`/scim/v2/:organizationId/Groups`) with organization-scoped membership, deprovisioning lifecycle handling, and bulk operations. Owners and admins can map SCIM groups to `admin`, `analyst`, or `viewer` with `PUT|DELETE /api/orgs/:organizationId/scim-groups/:groupId/role-mapping` and list mappings with `GET /api/orgs/:organizationId/scim-groups`. SCIM mappings never grant or change the owner role. Group membership changes apply the highest mapped role, or the SCIM provisioning base role when no mapped group applies. Authorized owner manual role changes are protected from later SCIM synchronization until explicitly cleared.
- Enterprise contracts with enterprise-only plans, external invoicing, seat/asset/assessment/observation limits, effective dates, status controls, and immutable usage metering enforced by database triggers. Organization members can read contract/usage status but cannot grant or remove paid plans; external-invoice changes use the protected platform-admin API.
- Durable security-event outbox with scheduled processing, exponential-backoff retries, dead-letter state, manual retry, and discard. Security events recorded directly during registration, organization creation, ownership transfer, organization deletion, and account deletion also create matching outbox rows.
- SIEM webhook integration with HTTPS-only SSRF protections, encrypted signing secret, HMAC request signatures, secret redaction, signed test delivery, stable delivery IDs, and receiver-side idempotency headers.
- Optional Cloudflare AI Gateway with automatic Workers AI fallback.
- Customer-managed read-only AI discovery collector ingestion with organization-scoped credentials, stable-fingerprint upserts, secret-redacted metadata, and default shadow-AI classification.
- Scheduled maintenance every 15 minutes: expired sessions, password resets, invitations, MFA challenges, OIDC states, rate-limit records, old outbox rows, expired chat history, monitoring evidence, and organization-configured AI security evidence retention. AI evidence cleanup removes old inspections/traces and only resolved findings, closed incidents, and decided approvals; active incidents, pending approvals, assets, and policies are retained.
- Enterprise data governance: organization data export including bounded AI security evidence, manual and scheduled retention purge, separate assessment/chat/monitoring/AI retention settings, member management, and governance status.
- Read-only assessments with retention, export, deletion, and deterministic rule results.
- Append-only organization audit log with pagination and export. Signed audit archives with SHA-256 digest, HMAC-SHA256 signature, 500-event/512 KiB limits, unique windows, overlap trigger, and append-only triggers.
- Persistent per-user/per-organization chat with configurable retention. Known credential formats and secret assignments are redacted before messages are sent to the AI model or stored, and historical chat responses/audit exports are redacted on read. Secret detection is defense-in-depth, not a guarantee for every arbitrary secret format; users should not submit credentials.
- Organization-controlled chat auditing, disabled by default, with administrator access requiring a recorded reason.
- Verified Stripe billing webhook receiver with bounded input, payload-identity checks, retryable processing leases, configured Price-ID entitlements, and payment/subscription-state validation. Multiple `v1` signatures are checked; incomplete events remain retryable.
- Provider-neutral security alerts with static allowlisted payloads and a configured HTTPS webhook.
- Local/test backup and restore with mode-0600 backup and manifest files, HMAC-signed manifests, atomic writes, SHA-256 checks, integrity checks, foreign-key checks, schema validation, and restore re-verification.
- Offline staging readiness checks for D1, preview database rejection, Workers AI binding and adapter, cookies/HSTS, email/origin, enterprise secrets, AI Gateway URL, and migration files/tracking.
- Responsive dashboard with real status and controls for MFA, sessions, API keys, SSO, SCIM, SIEM/outbox, governance, and existing assessment/chat/audit features.

## External requirements and configuration

Required for production: a real D1 database binding (`DB`), Workers AI binding (`AI`), canonical HTTPS `APP_ORIGIN`, `PUBLIC_APP_URL` when used, `EMAIL_FROM`, `EMAIL_API_KEY` for email, and Worker secrets `CREDENTIAL_ENCRYPTION_KEY` (32 bytes, base64/base64url) and `AUDIT_ARCHIVE_HMAC_KEY` (at least 32 characters). For operator-managed external-invoice contracts, also configure `PLATFORM_ADMIN_TOKEN` as a high-entropy `agp_` token; customer owners cannot grant their own paid plans. Optional: `AI_GATEWAY_URL`, `AI_GATEWAY_TOKEN`, `SECURITY_ALERT_WEBHOOK_URL`, `SECURITY_ALERT_WEBHOOK_TOKEN`, `CHAT_RETENTION_DAYS`, `AUDIT_ARCHIVE_AFTER_DAYS`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRICE_ENTERPRISE_PILOT`, `STRIPE_PRICE_ENTERPRISE_STANDARD`, `STRIPE_PRICE_ENTERPRISE_PLUS`. Local backup/restore uses `BACKUP_HMAC_KEY` or `--hmac-key-file`.

OIDC SSO, SCIM, API keys, MFA, SIEM configuration, and continuous AI agent security monitoring are managed in the application and stored in D1. Secrets are encrypted with `CREDENTIAL_ENCRYPTION_KEY`; plaintext tokens are returned only once at creation or rotation. Monitoring and AI discovery use per-asset `agm_` ingest credentials (`POST /api/monitoring/ingest` and `POST /api/ai/discovery/ingest`). Discovery batches are tenant-scoped, fingerprint-idempotent, and default new assets to unsanctioned; evidence and metadata are secret-redacted, and raw configuration is not stored.

Production D1 backup, point-in-time restore, live OIDC provider setup, live SIEM receivers, and production restore drills remain operator responsibilities. The local backup scripts do not cover D1. See [PLATFORM_SETUP.md](docs/PLATFORM_SETUP.md), [OPERATIONS.md](docs/OPERATIONS.md), [SECURITY.md](SECURITY.md), and [PRIVACY.md](PRIVACY.md).

For external-invoice contract administration, set the Worker secret `PLATFORM_ADMIN_TOKEN` to a unique random value prefixed with `agp_`. Use `PUT /api/platform/orgs/{organizationId}/contract` to provision or update a contract and `DELETE` with `{"confirm":true}` to remove it. Send the token only as `Authorization: Bearer ...` from a trusted operator system; never expose it in browser code or customer accounts. Stripe-managed contracts use the verified webhook instead.

## Database migrations

- `migrations/0001_platform.sql`: base users, organizations, memberships, sessions, resets, invitations, assessments, append-only audit logs, and rate limits.
- `migrations/0002_governance.sql`: assessment retention, ownership-transfer/deletion support, preserved creator references, and chat tables.
- `migrations/0003_operations.sql`: chat retention and immutable audit archives.
- `migrations/0004_enterprise.sql`: ownership guard, user MFA, OIDC SSO tables, API keys, SCIM tokens/identities, security-event outbox, SIEM webhooks, audit archive HMAC column and unique/overlap protections.
- `migrations/0005_monitoring.sql`: organization-scoped monitoring assets and hashed ingest credentials, sanitized observations, deduplicated incidents, incident history, and monitoring retention.
- `migrations/0006_enterprise_identity_contracts.sql`: SAML 2.0 SSO configuration, durable SAML request and replay cache, SCIM 2.0 Groups and membership, enterprise contracts, immutable usage events, and database-level seat, asset, assessment, and observation entitlement triggers.
- `migrations/0007_admin_chat_audit_billing.sql`: organization-controlled chat auditing (disabled by default) and billing webhook idempotency tracking.
- `migrations/0008_organization_mfa_enforcement.sql`: organization-wide MFA enforcement flag (disabled by default).
- `migrations/0009_scim_group_role_mappings.sql`: SCIM identity base roles and organization-scoped SCIM group-to-role mappings.
- `migrations/0010_scim_manual_role_overrides.sql`: manual role override protection for SCIM synchronization.
- `migrations/0011_ai_security.sql`: organization-scoped AI asset discovery and inventory, shadow AI and MCP discovery/governance, AI posture findings, workflow/transaction traces, runtime content inspections, enterprise AI policies, AI security incidents with an investigation timeline, the advisory AI security gateway boundary, human-approved enforcement approvals, and AI security retention.
- `migrations/0012_tenant_integrity_and_siem_leases.sql`: database-level cross-tenant reference guards and fenced SIEM outbox leases to prevent stale workers from finalizing deliveries.
- `migrations/0013_combined_asset_entitlements.sql`: organization-wide asset limits across monitoring assets and AI inventory, with explicit monitoring-mirror links to prevent double-counting.
- `migrations/0014_session_sso_provenance.sql`: records which successful OIDC/SAML authentication created each session so an SSO-linked account cannot use a password session to bypass organization MFA enforcement.

Do not edit an already-applied migration. Do not apply migrations to a live database without explicit approval.

## Local development

1. Install locked dependencies: `npm ci`.
2. Create a D1 database with Wrangler and add its real binding to `wrangler.jsonc`.
3. Apply migrations locally: `npx wrangler d1 migrations apply <database-name> --local`.
4. Copy `.dev.vars.example` to `.dev.vars`, set `APP_ORIGIN`, and generate secrets with `openssl rand -base64 32` for `CREDENTIAL_ENCRYPTION_KEY` and a long random value for `AUDIT_ARCHIVE_HMAC_KEY`.
5. Run `npm run dev`.

## Checks

```sh
npm test
npm run test:migrations
npm run check
npm run test:e2e
npm run readiness:staging -- --config wrangler.jsonc --env-file .dev.vars
BACKUP_HMAC_KEY=<secret> npm run backup:local -- --source ./local.sqlite --output ./backups
BACKUP_HMAC_KEY=<secret> npm run restore:local -- --backup ./backups/<file>.sqlite --manifest ./backups/<file>.sqlite.manifest.json --target ./restored.sqlite
```

Tests use local SQLite and a local Chromium harness; they do not use Cloudflare credentials. Live provider behavior requires staging verification.


## Cloudflare Access edge authentication

The Worker can require a Cloudflare Access application JWT on every incoming request. Set `CF_ACCESS_REQUIRED=true`, `CF_ACCESS_TEAM_DOMAIN=https://<your-team-name>.cloudflareaccess.com`, and `CF_ACCESS_AUD=<application-audience-tag>` as Worker variables. The Worker verifies the `Cf-Access-Jwt-Assertion` header against the team's `/cdn-cgi/access/certs` JWKS, matching the `kid` and RS256 signature and enforcing the exact issuer, application audience, expiry, and not-before claims. Signing keys are cached briefly and refreshed after a key mismatch.

When `CF_ACCESS_REQUIRED=true` but the domain or AUD is missing, requests fail closed with HTTP 503. If all Access variables are absent, local development remains compatible with the existing account login. Cloudflare Access is an edge gate only: users must still sign in to AgentGuard, and the application continues to enforce organization membership and server-side roles. This implementation supports Cloudflare Access RS256 signing; do not switch the Access application to ML-DSA-44 without adding a compatible validator.
