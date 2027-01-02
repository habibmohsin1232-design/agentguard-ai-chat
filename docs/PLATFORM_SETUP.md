# AgentGuard Global platform setup

## Architecture

The application is a Cloudflare Worker with static assets in `public/`, API logic in `src/platform.ts`, security primitives in `src/security.ts`, deterministic checks in `src/assessment.ts`, Cloudflare Workers AI, and Cloudflare D1. SQL migrations live in `migrations/`. The Worker does not invoke customer tools, fetch customer targets, or change external systems.

## Security design

Passwords are hashed with the versioned `pbkdf2-sha256-v2` format: three independent per-password random salts and three chained Web Crypto PBKDF2-HMAC-SHA-256 stages of 70,000 iterations each (210,000 total). Each Web Crypto call stays at or below Cloudflare Workers' 100,000-iteration limit. Legacy `pbkdf2-sha256` hashes with 210,000 iterations are rejected safely and require a password reset. The server issues 256-bit random session tokens and stores only SHA-256 digests in D1. Sessions expire after seven days; login replaces the presented session, password reset revokes all sessions, and logout deletes the current session. Cookies are `Secure`, `HttpOnly`, `SameSite=Strict`, and `Path=/`.

The `/api/session` response supplies a CSRF nonce held only in JavaScript memory. State-changing endpoints require both an exact same-origin `Origin` and a matching `X-CSRF-Token`. Origin checking fails closed: `APP_ORIGIN` must be configured and must be a valid canonical origin (no credentials, path, query, or fragment). Plain HTTP is accepted only for `localhost`, `127.0.0.1`, and `[::1]` development hosts. If `APP_ORIGIN` is missing or invalid, state-changing API requests are rejected with 403.

Password-reset and invitation links are generated only from a trusted configured origin. `APP_ORIGIN` is required. If `PUBLIC_APP_URL` is configured, it must be a valid canonical origin and must match `APP_ORIGIN`. If these checks fail, reset requests return the generic response without creating a token or sending email, and invitation creation fails with 503. Link tokens are placed in URL fragments, removed from browser history after page startup, and are not sent in the initial HTTP request. Legacy `?token=` query parameters are ignored and removed by the browser. Resets expire after 30 minutes and are consumed once; invitations expire after seven days and are accepted only by an authenticated user whose email matches the invite.

Registration and invitation responses do not reveal whether an email is already registered or is already a member. Registration returns the same 202 response for new and existing addresses and does not create a session. Inviting an existing member or an address with a pending invitation returns the same 201 response as a successful invitation without sending another email. Password-reset responses are generic. Login failures return the same 401 message and run a dummy password verification when the account is absent.

Persistent throttles use a hash of the trusted `CF-Connecting-IP`, action, and (where appropriate) account identity. User-provided forwarding headers are ignored. Each bucket increment is one SQL `INSERT ... ON CONFLICT DO UPDATE ... RETURNING count` statement; tests exercise concurrent increments against local SQLite. Cleanup of expired rows is a separate batch and is not part of the counter update. Cloudflare D1 behavior under distributed production load has not been benchmarked in this repository; configure Cloudflare edge protections and monitor D1 capacity for production traffic.

Internal errors, including rejected async route handlers, are logged as structured JSON with the operation, method, sanitized path, and error class name, and the client receives a sanitized 503 response. Request bodies, passwords, emails, tokens, secrets, error messages, and provider responses are not logged. Email provider failures log only a status or error class name.

## Monitoring and incidents

Monitoring is event-driven: collectors submit authenticated observations to `POST /api/monitoring/ingest`, and the Worker assesses configuration snapshots in memory with the read-only engine. It is not continuous inline interception of customer traffic. Every 15 minutes the Cron Trigger also runs a scheduled monitoring sweep. The sweep uses a hashed bucket claim in `rate_limits` for idempotent, concurrency-safe execution, marks active assets with no evidence for 24 hours as `unknown` with a null outcome, records `monitoring.scheduled_check_completed` or `monitoring.scheduled_check_failed` audit events for every organization (including quiet sweeps with no updates), and releases the claim on failure so the next run can retry. Scheduled audit IDs are deterministic per organization and bucket, so a retry after a partial audit failure does not duplicate records. It never creates incidents from missing evidence or ordinary health checks. A configuration change that increases risk (higher severity, higher risk score, or new findings after a lower-risk observation) opens or updates a deduplicated `risk-regression` incident. Each newly opened incident queues one security event for the organization SIEM outbox (with the incident severity preserved) and sends one allowlisted alert through the configured security alert webhook; repeated observations on an existing incident do not send another alert. Retention cleanup deletes old observations and resolved incidents in the scheduled maintenance job. AI security evidence has its own per-organization retention window and is purged by the AI scheduled sweep every 15 minutes.

## Collector-driven AI asset discovery

A customer-managed, read-only collector can report AI assets to `POST /api/ai/discovery/ingest`. First create a dedicated monitoring asset for the collector in the organization dashboard and store its one-time `agm_` ingest credential in the customer's secret manager. Never put that credential in source code, logs, tickets, or chat.

The collector sends a JSON batch with 1–25 assets, for example:

```json
{
  "discoverySource": "collector",
  "assets": [
    {
      "fingerprint": "endpoint:customer-support-agent-01",
      "name": "Customer Support Agent",
      "assetKind": "ai_agent",
      "environment": "production",
      "vendor": "Example AI",
      "capabilities": ["read_only", "tool_call"],
      "dataClasses": ["customer_data"],
      "metadata": {
        "provider": "Example AI",
        "deployment": "support-prod"
      }
    }
  ]
}
```

Send it with `Authorization: Bearer <collector-ingest-token>` and `Content-Type: application/json`. The token scopes the batch to the organization that owns the monitoring asset; an organization ID in the request body is ignored. A batch is limited to 64 KB and 25 assets, and the collector is rate-limited. Fingerprints are stable per-organization identifiers: repeated discoveries update the existing inventory row rather than creating duplicates.

New discoveries are always marked unsanctioned (shadow AI), even if the collector submits a `sanctioned` field. An organization owner/admin must approve them through the authenticated inventory controls. Metadata is secret-redacted before persistence. The collector must run within the customer's authorized environment and only inspect sources the customer has explicitly approved. AgentGuard receives reported metadata; it does not scan the customer's network, call their cloud APIs, or execute agent tools itself.

This endpoint provides the secure ingestion contract, not a pre-installed enterprise scanner. Source-specific collection (endpoint, browser, code repository, cloud, or network) must be supplied and permissioned by the customer.

## Roles

| Capability | Owner | Admin | Analyst | Viewer |
| --- | --- | --- | --- | --- |
| Read organization details | Yes | Yes | Yes | Yes |
| Change organization settings, assessment/chat/AI security retention, and MFA enforcement | Yes | Yes | No | No |
| List/manage members and invitations | Yes | Yes, except owner/admin restrictions | No | No |
| Create assessments | Yes | Yes | Yes | No |
| Read/export assessments | Yes | Yes | Yes | Yes |
| Delete assessments | Yes | Yes | No | No |
| Read/export audit log, create/list/download sealed audit archives | Yes | Yes | No | No |
| Transfer ownership / delete organization | Yes | No | No | No |
| Export/delete own account | Yes, after transferring owned organizations | Yes, after transferring owned organizations | Yes | Yes |
| Use AI assistant and own chat history | Yes | Yes | Yes | No |

The API looks up organization membership for each organization-scoped request. IDs, roles, and permissions supplied by a browser are never trusted. Report/detail queries include both the requested object ID and organization ID.

## Tenant and data boundaries

The D1 schema has explicit foreign keys and organization membership relationships. The only persisted assessment payload is the deterministic assessment result, containing rule status, explanations, recommendations, paths, and limitations; the original config is never inserted or logged. Assessment results redact candidate secret values.

SCIM group-to-role mapping is managed by organization owners and admins with `GET /api/orgs/:id/scim-groups` and `PUT|DELETE /api/orgs/:id/scim-groups/:groupId/role-mapping`. The only allowed roles are `admin`, `analyst`, and `viewer`; `owner` and all other values are rejected. Each mapping belongs to one organization and one SCIM group. When a group mapping changes or group membership changes, member roles are recomputed: the highest mapped role applies, or the SCIM provisioning base role (`analyst` or `viewer`) when no mapped group applies. Organization owners are never changed by SCIM mapping or membership synchronization. Mapping creation, update, deletion, and member role changes are audited, and mapping events are queued in the security-event outbox. SCIM bearer tokens are trusted provisioning credentials; protect them, because they can change group membership for groups that an administrator has mapped.

Organization-wide MFA enforcement is configured with `PATCH /api/orgs/:id` using the boolean `requireMfa` (owner/admin with step-up; disabled by default). When enabled, organization-scoped routes return 403 with `mfaEnrollmentRequired: true` for interactive password sessions that have not enabled TOTP MFA. Account routes stay available so the user can enroll MFA. The SSO exception is bound to the current session and organization: it is recorded only after a successful OIDC or SAML callback and only while the matching SSO identity remains active. A password session for a user who also has an SSO identity is still required to complete local MFA. Customers must enforce MFA in their identity provider; AgentGuard trusts successful SSO authentication for this exception and does not currently normalize provider-specific `amr`, `acr`, or SAML authentication-context values into an independent MFA attestation.

AI security evidence retention is configured per organization with `PATCH /api/orgs/:id` using `aiSecurityRetentionDays` (integer 1-3650; default 180). The 15-minute AI security sweep purges old runtime inspections and traces, resolved findings, closed/resolved incidents, and decided approvals after that period. Active incidents, pending approvals, AI assets, MCP registrations, and policy configuration are retained. Purge counts are recorded in the append-only organization audit log. Organization exports include organization-scoped AI security records and redacted inspection/trace evidence, but never credential hashes or encrypted provider secrets.

Persistent chat history is stored in `chat_conversations` and `chat_messages`. Chat context is passed through the shared secret redactor before it is sent to the model or persisted; assistant replies are also redacted before persistence. Conversation reads, chat-audit views, and chat-audit exports redact legacy stored text at the response boundary. The detector covers known token formats and common secret assignments but cannot identify every arbitrary secret string, so integrations and users must still avoid submitting credentials. Each conversation and message includes the organization ID and owning user ID. List, read, append, and delete queries require all of: matching organization membership with `chat:use`, organization ID, user ID, conversation ID where applicable, and a non-expired conversation. A non-owner user in the same organization receives 404 for another user's conversation. Chat retention is resolved per organization: the deployment default is `CHAT_RETENTION_DAYS` (integer 1-365, default 30; invalid values fall back to 30), and owners/admins can set `chatRetentionDays` (integer 1-365 or null to use the deployment default). Conversations and messages expire after the organization's retention window following the last activity; expired conversations for the current user and organization are deleted on chat access. Deleting a user or organization removes their chat history. The model receives only its security prompt and the current request messages; organization IDs and organization records are not inserted into the model prompt.

Audit rows contain actor, organization, event, timestamp, and bounded safe metadata. Triggers reject audit row deletes and reject updates to identity, event, metadata, or timestamp fields. The only permitted update is the foreign-key action that clears `actor_user_id` to null when the referenced user account is deleted. Application routes expose audit events only to owner/admin roles and scope list/export queries by organization ID. Audit logs are retained after organization deletion and after account deletion (the actor reference becomes null), because the audit table is append-only. Organization deletion removes assessments, invitations, chat conversations/messages, and memberships. Do not add sensitive user input or secrets to audit metadata.

Audit events are retained indefinitely by default and there is no individual event deletion route. Archival copies old events older than `AUDIT_ARCHIVE_AFTER_DAYS` (integer 1-3650, default 365) into the `audit_archives` table, sealed with a SHA-256 digest over the organization, archive window, and ordered entries. Archive rows have append-only triggers; the only permitted update is `created_by` clearing to null after account deletion. Archive queries require matching organization membership and organization ID, list metadata without entries, and verify the digest and entry count before returning entries. Archives remain after organization deletion. Archiving does not delete any hot audit event.

## Account and organization controls

- `GET /api/account/export`: authenticated user's profile, memberships, and assessment summaries created by that user. No password hashes, token hashes, or session secrets are included.
- `DELETE /api/account`: requires CSRF, current password, and `confirm: "DELETE"`. Fails with 409 if the user is still an owner of any organization. Deletes the user and their sessions, resets, reviews/memberships, and chat history. Assessments created by the user and invitations sent by the user are preserved with a null creator/inviter reference.
- `POST /api/orgs/:id/transfer-ownership`: owner only; requires target member, current password, and `confirm: "TRANSFER"`. Updates roles in one D1 batch while keeping exactly one owner.
- `DELETE /api/orgs/:id`: owner only; requires current password and `confirm` equal to the exact organization name. Deletes organization records and retains append-only audit events under the organization ID.
- Invitations: `GET /api/orgs/:id/invitations` lists pending invitations without token hashes; `DELETE /api/orgs/:id/invitations/:invitationId` revokes a pending invitation after CSRF and `confirm: true`. Admins cannot revoke admin invitations.
- Assessments: retention is configured with `PATCH /api/orgs/:id` using `assessmentRetentionDays` (integer 1-3650). Chat retention is configured with the same endpoint using `chatRetentionDays` (integer 1-365 or null). Expired assessments for the organization are purged when assessments are listed, created, viewed, or exported. AI security retention is configurable independently through `aiSecurityRetentionDays`. `DELETE /api/orgs/:id/assessments/:assessmentId` requires `assess:manage` and `confirm: true`. `GET /api/orgs/:id/assessments/export` exports up to 500 latest assessments. Existing single-report export remains at `GET /api/orgs/:id/assessments/:assessmentId?format=json`.
- Audit export: `GET /api/orgs/:id/audit-logs/export` exports up to 5000 latest organization audit entries and records an `audit.exported` event.
- Audit archives: `POST /api/orgs/:id/audit-logs/archives` (owner/admin, `confirm: true`) seals eligible old events; `GET /api/orgs/:id/audit-logs/archives` lists archive metadata; `GET /api/orgs/:id/audit-logs/archives/:archiveId` verifies and returns archive entries. Archive creation records an `audit.archived` event and archive access records `audit.archive_accessed`.
- Health: `GET /api/health` returns `status`, `service`, `database` (`ok` or `unavailable`), and `timestamp` only. It returns 200 when the database check passes and 503 otherwise. It exposes no secrets, bindings, configuration values, or infrastructure identifiers.

All destructive actions require server-side authorization and CSRF validation. Member removal, invitation revocation, assessment deletion, conversation deletion, account deletion, and organization deletion also require confirmation fields; the dashboard asks for confirmation before sending them.

## D1 setup and migrations

Migrations are in `migrations/`: `0001_platform.sql`, `0002_governance.sql`, `0003_operations.sql`, `0004_enterprise.sql` (ownership guard, MFA, OIDC SSO, API keys, SCIM, outbox, SIEM, and archive signing/overlap protections), `0005_monitoring.sql` (monitoring assets, ingest credentials, sanitized observations, deduplicated incidents, incident history, and monitoring retention), `0006_enterprise_identity_contracts.sql` (SAML 2.0 SSO, SCIM Groups, enterprise contracts, usage metering, and entitlement triggers), `0007_admin_chat_audit_billing.sql` (organization-controlled chat auditing and billing webhook idempotency), `0008_organization_mfa_enforcement.sql` (organization-wide MFA enforcement flag), `0009_scim_group_role_mappings.sql` (SCIM identity base roles and SCIM group-to-role mappings), `0010_scim_manual_role_overrides.sql` (manual SCIM role override protection), `0011_ai_security.sql` (AI asset discovery and inventory, shadow AI and MCP governance, posture findings, workflow traces, runtime inspections, AI policies, AI incidents and forensic evidence, the advisory AI security gateway boundary, human-approved enforcement approvals, and AI security retention), and `0012_tenant_integrity_and_siem_leases.sql` (D1 tenant-reference guards plus fenced SIEM outbox delivery leases), and `0013_combined_asset_entitlements.sql` (one shared enterprise asset limit across monitoring and AI inventory, with explicit mirror links to avoid double-counting), and `0014_session_sso_provenance.sql` (records immutable, tenant-bound OIDC/SAML authentication provenance for each SSO session). Apply all migrations in order to a new database. Upgrade tests cover 0001 through 0014; production migration must still be run against the explicitly configured production database.

1. Create a D1 database and note the real ID Wrangler returns:

   ```sh
   npx wrangler d1 create agentguard-db
   ```

2. Add the actual database name and ID under `d1_databases` in `wrangler.jsonc`, using binding `DB` and migrations directory `migrations`. The top-level `wrangler.jsonc` intentionally contains no fabricated production Cloudflare ID. If using `npm run e2e:dev`, copy the same binding to `wrangler.e2e.jsonc`.
3. Apply locally:

   ```sh
   npx wrangler d1 migrations apply agentguard-db --local
   ```

4. For a separately provisioned remote database, apply with `--remote` only when intentionally operating on that database. Never run this command against production without the organization's deployment approval.

The `Production D1 migrations` GitHub Actions workflow on `agentguard-platform-completion-v1` is a guarded alternative for a provisioned production database. Set repository or `production`-environment variables `D1_DATABASE_NAME` and `D1_DATABASE_ID`, plus `CLOUDFLARE_ACCOUNT_ID`, and the `CLOUDFLARE_API_TOKEN` secret. The workflow verifies the exact remote database name and UUID, then requires the explicit `APPLY PRODUCTION MIGRATIONS` dispatch choice before applying migrations. It does not create the database, edit Wrangler production binding configuration, or deploy the Worker. Configure required reviewers on the GitHub `production` environment before enabling production operations.

Migration `0001_platform.sql` creates the initial tables. Migration `0002_governance.sql` adds assessment retention, ownership-transfer/deletion support, preserved assessments/invitations on user deletion, retained append-only audit events after organization deletion, and chat tables. Migration `0003_operations.sql` adds per-organization chat retention and immutable audit archives. Migration `0004_enterprise.sql` adds enterprise identity, SSO, API keys, SCIM, SIEM, and outbox structures. Migration `0005_monitoring.sql` adds monitoring assets, observations, incidents, and history. Migration `0006_enterprise_identity_contracts.sql` adds SAML, SCIM groups, contracts, and usage metering. Migration `0007_admin_chat_audit_billing.sql` adds organization-controlled chat auditing and billing webhook idempotency. Migration `0008_organization_mfa_enforcement.sql` adds the organization `require_mfa` flag. Migration `0009_scim_group_role_mappings.sql` adds `scim_identities.base_role` with a backfill from current membership roles and the `scim_group_role_mappings` table. Migration `0010_scim_manual_role_overrides.sql` adds `manual_role_override`, `role_override`, and `manual_override` columns to `organization_members` for SCIM role reversion protection. Migration `0011_ai_security.sql` adds the AI asset inventory, posture, runtime inspection, policy, incident, and gateway tables. Migration `0012_tenant_integrity_and_siem_leases.sql` adds database-level tenant relationship checks and the SIEM outbox lease token. Migration `0013_combined_asset_entitlements.sql` combines monitoring and AI inventory assets under one enterprise asset limit and records explicit monitoring mirror relationships. Migration `0014_session_sso_provenance.sql` records the protocol, issuer, organization, and timestamp of the successful SSO authentication that created a session; password sessions receive no SSO evidence, and evidence is removed when the session or organization is deleted. Keep future schema changes in new numbered migration files; do not edit an already-applied migration.

### Dedicated Preview database

The Worker Preview configuration maps `DB` to the dedicated `agentguard-preview-db` database under `previews.d1_databases` in `wrangler.jsonc`; it does not add a D1 binding to the top-level production configuration. The separate `wrangler.preview-migrations.jsonc` file exposes that same database to Wrangler migrations as `PREVIEW_DB` and contains the existing dedicated Preview identity committed by the repository owner. No Cloudflare credentials or API keys are committed.

When intentionally ready to initialize/update the Preview database, use the manual GitHub Actions workflow `Preview D1 migrations` on branch `agentguard-platform-completion-v1` or run:

```sh
npx wrangler d1 migrations apply agentguard-preview-db --remote --config wrangler.preview-migrations.jsonc
```

This command targets only the remote Preview D1 database. The workflow verifies its fixed database name and UUID, then checks that no migrations remain pending. It is separate from the production migration workflow and never deploys the Worker.

## SIEM and SSO live-staging verification

The implementation is provider-neutral; a successful unit test does not prove a customer's identity provider or SIEM receiver is compatible. Complete these checks in a dedicated staging organization before onboarding an enterprise:

1. Keep the same `CREDENTIAL_ENCRYPTION_KEY` across Worker instances. Set the canonical HTTPS `APP_ORIGIN` and verify that the OIDC callback registered at the identity provider is `/api/auth/sso/callback`.
2. For OIDC, configure the issuer, client ID, and client secret in the organization's SSO settings. Test a complete sign-in using the provider's real discovery document and JWKS. Confirm verified email, PKCE, nonce, state/browser binding, multi-audience `azp`, and disabled-identity handling.
3. For SAML, configure the organization's IdP entity ID, HTTPS SSO URL, and current signing certificate. Register the generated SP Entity ID and callback/metadata values with the IdP. Test a signed assertion, then confirm replayed, expired, unsigned, or wrong-audience assertions are rejected.
4. For SCIM, create an organization-scoped token and keep the one-time plaintext value in the identity provider's secret store. Test user and group create/update/deactivate flows, pagination, bulk limits, group role mapping, manual role override, token revocation, and owner protection.
5. For SIEM, configure an HTTPS receiver and signing secret, select subscribed event types, then send the built-in test event. Verify the HMAC over `<timestamp>.<body>`, reject stale timestamps, and deduplicate by `Idempotency-Key` or `X-AgentGuard-Delivery-Id`. Retries can repeat a delivery when the receiver accepted an event but its response was lost, so the receiver must enforce idempotency.
6. Generate real audit/security events and confirm delivery, retry, dead-letter, manual retry, and discard behavior. Check that payloads contain no request bodies, credentials, or raw assessment inputs.

The automated suite covers protocol validation, session-bound OIDC/SAML authentication evidence, password-session MFA enforcement, tenant isolation, SCIM race conditions, and SIEM outbox concurrency using local/test adapters. Live provider credentials, organization-specific IdP settings, SIEM receiver behavior, and production D1 state are not present in this repository and must be verified in the organization's staging account.
## Local development

Requirements: Node.js 24 recommended (Node 22.5+ for `node:sqlite` tests), npm, Wrangler, D1, and Workers AI access.

```sh
npm ci
cp .dev.vars.example .dev.vars
# Add the real D1 binding to wrangler.jsonc before starting the API.
npx wrangler d1 migrations apply agentguard-db --local
npm run dev
```

Local Worker URL defaults to `http://localhost:8787`; set `APP_ORIGIN` to exactly that origin in `.dev.vars`. If `PUBLIC_APP_URL` is set, it must equal `APP_ORIGIN`. Local Workers AI usage may require Wrangler login and may incur account usage. `.dev.vars` is gitignored.

## Configuration and secrets

Public/non-secret runtime configuration:

- `APP_ORIGIN`: required exact canonical origin for Origin checks and email link generation.
- `PUBLIC_APP_URL`: optional public origin for reset/invitation links; if set, must be valid and must equal `APP_ORIGIN`.
- `EMAIL_FROM`: verified sender identity configured with Resend.
- `CHAT_RETENTION_DAYS`: optional deployment default for chat history retention (integer 1-365, default 30; invalid values fall back to 30).
- `AUDIT_ARCHIVE_AFTER_DAYS`: optional archive threshold for old audit events (integer 1-3650, default 365; invalid values fall back to 365).
- `SECURITY_ALERT_WEBHOOK_URL`: optional provider-neutral HTTPS webhook destination for allowlisted security alerts. Not configured in this repository. Without a valid URL, alert delivery is skipped and reported as skipped.

Private server-only secrets:

- `EMAIL_API_KEY`: Resend API key. Configure hosted deployments with `npx wrangler secret put EMAIL_API_KEY`.
- `SECURITY_ALERT_WEBHOOK_TOKEN`: optional Bearer token for the configured alert webhook.
- `CREDENTIAL_ENCRYPTION_KEY`: required for MFA, OIDC client secrets, and SIEM signing secrets. Use 32 random bytes encoded as base64 or base64url. Rotating it invalidates encrypted MFA secrets, OIDC client secrets, and SIEM signing secrets until they are reconfigured.
- `AUDIT_ARCHIVE_HMAC_KEY`: required for creating and verifying signed audit archives. Use a random value of at least 32 characters.
- `AI_GATEWAY_URL`: optional Canonical HTTPS Cloudflare AI Gateway URL without credentials, query, fragment, loopback, or private host. When set, chat tries the gateway and falls back to Workers AI.
- `AI_GATEWAY_TOKEN`: optional Bearer token for the AI Gateway.

Local backup/restore only: `BACKUP_HMAC_KEY` or `--hmac-key-file`. Never store keys in manifests, browser assets, source files, or logs.

No Cloudflare credentials or API keys are committed. Existing Preview database identifiers are present only in preview configuration. Set `APP_ORIGIN` and `PUBLIC_APP_URL` to HTTPS production origins before real users are invited.

## Enterprise endpoints

Account routes:

- `GET /api/account/mfa`, `POST /api/account/mfa/setup`, `POST /api/account/mfa/confirm`, `POST /api/account/mfa/disable`, `POST /api/account/mfa/recovery-codes`
- `POST /api/account/step-up`
- `GET /api/account/sessions`, `DELETE /api/account/sessions`, `DELETE /api/account/sessions/:sessionId`
- `POST /api/account/password`, `GET /api/account/export`, `DELETE /api/account`
- `POST /api/login/mfa`, `GET /api/auth/sso/start?organizationId=...`, `GET /api/auth/sso/callback`

Organization owner/admin routes (step-up required for mutations):

- `GET|POST /api/orgs/:organizationId/api-keys`, `POST .../api-keys/:keyId/rotate`, `DELETE .../api-keys/:keyId`
- `GET|POST /api/orgs/:organizationId/scim-tokens`, `DELETE .../scim-tokens/:tokenId`
- `GET|PUT|DELETE /api/orgs/:organizationId/sso`
- `GET|PUT|DELETE /api/orgs/:organizationId/siem`, `POST .../siem/test`
- `GET /api/orgs/:organizationId/security/status`, `GET .../security/outbox`, `POST .../security/outbox/process`, `POST .../security/outbox/:eventId/retry`, `DELETE .../security/outbox/:eventId`
- `GET /api/orgs/:organizationId/governance`, `POST .../governance/purge`, `GET .../data-export`

SCIM base URL: `https://<app-origin>/scim/v2/<organizationId>` with `GET|POST .../Users`, `GET|PUT|PATCH|DELETE .../Users/:id`, Groups and Bulk routes, and `GET .../ServiceProviderConfig`. SCIM request bodies accept `application/json` and `application/scim+json`. Use SCIM bearer tokens created in the dashboard. SCIM group-to-role mappings are managed at `GET /api/orgs/:organizationId/scim-groups` and `PUT|DELETE /api/orgs/:organizationId/scim-groups/:groupId/role-mapping` with body `{ role: "admin" | "analyst" | "viewer" }` or `{ confirm: true }`; mappings grant `admin`, `analyst`, or `viewer` only and never change the organization owner. API keys use `Authorization: Bearer agk_...` and allowlisted scopes; they cannot manage the organization or transfer ownership.

OIDC callback URL: `https://<app-origin>/api/auth/sso/callback`. Configure the same URL at the identity provider. Discovery uses `<issuer>/.well-known/openid-configuration`; PKCE S256, state, nonce, JWKS validation, verified email, and safe linking are enforced. OIDC-created accounts receive an unusable random password hash and must use SSO or password reset.

## Email provider

Create a Resend account, verify the sender domain/address, set `EMAIL_FROM`, then configure `EMAIL_API_KEY` as a Worker secret. The integration uses Resend's server-side email endpoint with tokenized, expiring links. Failed delivery deletes the just-created reset/invitation row and does not expose a link/token. Provider responses and request bodies are not logged. Without Resend configuration, reset requests return the generic message and no token is created; invitation creation fails with 503.

## Testing and checks

```sh
npm test
npm run test:migrations
npm run check
npm run test:e2e
npm run readiness:staging
```

The Vitest suite exercises password hashing, role policy, assessment evidence/redaction, unauthenticated access, cross-tenant denial, fail-closed origin checks, trusted email-link generation, non-enumerating registration/invitation responses, sanitized logging, concurrent rate-limit increments, account export/deletion, ownership transfer and concurrency, organization deletion, invitation listing/revocation, assessment retention/deletion/export, audit export, audit archival/HMAC integrity and tampering, MFA/step-up/session revocation, OIDC discovery/PKCE/state/nonce/JWKS verification and account linking, API key scopes/expiry/rotation/revocation, SCIM provisioning/authorization/isolation, SIEM SSRF/HTTPS/redirect/HMAC/redaction and outbox retry/backoff/dead-letter behavior, monitoring asset registration/ingest redaction/idempotency/risk tracking/incident lifecycle/retention/rate limits, health output, alert filtering and webhook adapter behavior, backup/restore integrity and tamper rejection, staging readiness checks, configurable chat retention and isolation, and frontend token/XSS regressions. Tests use a local in-memory SQLite adapter that applies all migrations (0001 through 0014); no live Cloudflare account or email provider is used. `npm run test:migrations` runs upgrade and constraint tests for migrations 0001 through 0014. `npm run check` type-checks and runs `wrangler deploy --dry-run`. Browser E2E tests use local mocks and require a Chromium binary with its system libraries.

`npm run test:e2e` runs real Chromium browser tests against the local Worker handler, local SQLite adapter, static assets, and a fake local email capture. It requires the Playwright Chromium headless shell (`npx playwright install chromium --only-shell`) and skips with a message when browser tooling is unavailable. It does not deploy or call Cloudflare. `npm run readiness:staging` performs offline staging configuration checks and never prints secret values.

The test adapter is not a substitute for tests against Cloudflare's D1 service in a staging account. Email delivery, Workers AI model output, cookie behavior in a deployed Worker, alert webhook delivery, and Cloudflare edge rate limiting still require preview/staging verification.

## Deployment preparation and current limitations

Before a real deployment, configure the production D1 binding using its actual database ID, apply migrations to the intended database with explicit approval, bind Workers AI, set `APP_ORIGIN` and `PUBLIC_APP_URL`, configure `EMAIL_FROM`, add `EMAIL_API_KEY` as a Worker secret, and verify HTTPS/cookie behavior. Review data retention, Cloudflare account limits, backups, incident response, and provider terms for the intended organization. This repository's checks do not deploy.

Current intentional limitations:

- SCIM bulk operations, organization-controlled chat audit, and a verified Stripe webhook receiver are implemented. Payment processing still depends on operator-configured Stripe secrets; enterprise contracts are administered only by the platform operator or verified Stripe billing events. Organization owners and admins have read-only contract status access and cannot grant themselves paid entitlements. For external invoices, use the protected `PLATFORM_ADMIN_TOKEN` Worker secret and the `PUT|DELETE /api/platform/orgs/{organizationId}/contract` endpoint from a trusted operator system; never expose this token to customer browser code.
- No production D1 database ID is committed and no production migration was applied in this pass.
- Email delivery requires real Resend configuration; tests mock the provider.
- MFA, OIDC SSO, SCIM, API keys, SIEM, AI Gateway, and customer-managed AI discovery collectors require live staging verification with the relevant providers or customer-authorized collector. OIDC requires a provider discovery document, JWKS, and verified email claims.
- Local/test SQLite backup and restore scripts are implemented with HMAC manifests, mode-0600 files, integrity/foreign-key checks, and schema validation. Production D1 backup, point-in-time restore, and production restore drills remain operator/Cloudflare requirements. See [OPERATIONS.md](OPERATIONS.md).
- SCIM group-to-role mappings can grant `admin`, `analyst`, or `viewer`, never `owner`. SCIM bearer tokens are trusted provisioning credentials: a token can change membership of a mapped group, so token custody and revocation matter.
- Organization-wide MFA enforcement is session- and organization-scoped. Only a session created by successful OIDC/SAML authentication with a still-active matching identity can use the SSO exception; password sessions for SSO-linked users still require local MFA. Customers must enforce MFA at their identity provider; provider-specific `amr`/`acr` and SAML authentication-context claims are not independently evaluated by AgentGuard.
- Assessment engine is a static configuration review, not an external penetration test.
- Monitoring and AI discovery are ingest-driven: collectors send approved observations, discovered asset metadata, or AI runtime events. The scheduled 15-minute sweep checks stored monitoring state; AgentGuard itself does not scan customer networks, contact customer agents, or intercept all customer AI traffic. Incident and finding severities use `high`, `medium`, and `low`, while asset security status uses `critical`, `warning`, `healthy`, and `unknown`.
- Audit logs and archives are append-only and retained after organization deletion; there is no per-event audit deletion workflow. Archives do not delete hot audit events.
- Security alert delivery requires an operator-configured HTTPS webhook. SIEM delivery requires a per-organization HTTPS webhook; without one, outbox events are marked skipped.
- The app does not claim production certification.


## Cloudflare Access edge JWT validation

To put AgentGuard behind Cloudflare Access, configure an Access self-hosted application for the Worker hostname. Keep the application's signing algorithm on RS256. In Worker environment variables, set:

- `CF_ACCESS_REQUIRED=true`
- `CF_ACCESS_TEAM_DOMAIN=https://<your-team-name>.cloudflareaccess.com`
- `CF_ACCESS_AUD=<the application's Application Audience (AUD) tag>`

The Worker reads the `Cf-Access-Jwt-Assertion` header and fetches public signing keys from `https://<your-team-name>.cloudflareaccess.com/cdn-cgi/access/certs`. It checks the RS256 signature using the token's `kid`, then checks the exact configured issuer, the configured AUD value, `exp`, and `nbf` (and rejects a future `iat`). JWKS responses are cached for five minutes and refreshed once after a key mismatch to handle signing-key rotation. Missing or malformed required configuration and unavailable signing keys fail closed; missing, malformed, expired, wrong-issuer, wrong-audience, or bad-signature tokens are rejected.

For local development, leave the three variables unset. If `CF_ACCESS_REQUIRED=true` is set without both the team domain and AUD, all requests return 503 instead of silently bypassing Access. Access JWT validation is an additional edge-authentication layer, not an AgentGuard account or organization role: the normal AgentGuard login, membership lookup, tenant checks, and Owner/Admin/Analyst/Viewer authorization remain mandatory. The current validator intentionally supports RS256; ML-DSA-44 tokens require a separate implementation and key endpoint.
