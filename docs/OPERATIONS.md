# Operations, backup, and recovery

This document separates implemented application behavior from operator and Cloudflare account requirements.

## Implemented in the application

- Append-only organization audit log with pagination and export.
- Signed immutable audit archives with SHA-256 digest, HMAC-SHA256 signature, 500-event and 512 KiB limits, unique window constraints, overlap trigger, rate limiting, and append-only triggers.
- Per-organization assessment and chat retention, scheduled cleanup, manual purge, and organization data export.
- Scheduled maintenance every 15 minutes via the Worker `scheduled` handler: expired sessions, password resets, invitations (including accepted invitations after 30 days), MFA challenges, OIDC states, rate-limit records, outbox history, and expired chat history for all organizations (including inactive users and removed members). Chat is also deleted when a member is removed.
- Security-event outbox with pending/delivered/skipped/dead-letter states, exponential retry backoff, dead-letter retention, manual retry/discard, and manual processing.
- SCIM group-to-role mapping for admin, analyst, and viewer with safe membership role synchronization, owner protection, and audit events for mapping creation, update, and deletion.
- SIEM webhook delivery with HTTPS-only URL validation, SSRF blocks, encrypted signing secret, HMAC request signatures, secret redaction, test delivery, and no secret logging.
- Optional AI Gateway with Workers AI fallback.
- MFA, step-up, organization-wide MFA enforcement, OIDC SSO, API keys, SCIM, governance, and dashboard controls.
- Local/test backup and restore with mode-0600 files, HMAC manifest, atomic writes, integrity/foreign-key checks, schema validation, and restore verification.
- Offline staging readiness checks with explicit preview database rejection, exact AI binding checks, cookie/HSTS checks, enterprise secret checks, and migration tracking checks.

## Security event delivery and SIEM

Each security-related audit event also inserts an outbox row. This includes directly recorded events for registration, organization creation, ownership transfer, organization deletion, and account deletion; the audit row and outbox row share the same event ID. The outbox row contains event type, organization/actor references, and timestamps, not audit metadata or request data. A Worker cron runs every minute for outbox processing; cleanup runs on the every-15-minute boundary.

- If the organization has no enabled SIEM webhook, rows become `skipped` with note `siem_not_configured`.
- If the event is not subscribed, the row becomes `skipped` with note `event_not_subscribed`.
- Failed delivery retries with backoff 30s, 60s, 120s, and 240s. After five attempts, the row becomes `dead_letter`.
- Operators can list outbox rows, retry or discard dead-letter/skipped rows, and trigger processing from the dashboard or API.
- SIEM requests include `X-AgentGuard-Event`, `X-AgentGuard-Timestamp`, and `X-AgentGuard-Signature: sha256=<hmac>` over `<timestamp>.<body>`.
- SIEM URLs must be HTTPS on port 443, with no credentials, query, fragment, loopback, private IP literal, or common internal hostname. Redirects are rejected.
- Global security alerts remain provider-neutral and use the allowlisted static alert payload with `SECURITY_ALERT_WEBHOOK_URL` and optional `SECURITY_ALERT_WEBHOOK_TOKEN`.
- Stripe webhook processing checks every supplied `v1` signature. A unique-constraint conflict for an already stored Stripe event ID returns `duplicate: true`; other database failures return 503 so Stripe retries delivery.

## Audit archive policy

- Audit events are append-only and retained indefinitely by default. There is no individual event deletion route.
- Archival (`POST /api/orgs/:id/audit-logs/archives`, `confirm: true`, owner/admin) requires `AUDIT_ARCHIVE_HMAC_KEY`.
- Each archive window starts at the previous watermark and ends at the cutoff. The insert trigger rejects any overlapping window; the unique index rejects duplicate windows. Concurrent creation returns 409 without corrupting data.
- Windows over 500 events or 512 KiB return 413. Archive more often or adjust `AUDIT_ARCHIVE_AFTER_DAYS`.
- `GET .../archives/:archiveId` verifies both the SHA-256 digest and HMAC-SHA256 signature before returning entries. A mismatch returns 409 without entries.
- Archive rows are append-only. Archives remain after organization deletion.

## Backup and restore (local/test)

Scripts work only on local SQLite files. They never call Cloudflare and do not provide production D1 backup.

```sh
export BACKUP_HMAC_KEY="<secret of at least 32 characters>"
npm run backup:local -- --source ./local.sqlite --output ./backups
npm run restore:local -- --backup ./backups/<file>.sqlite --manifest ./backups/<file>.sqlite.manifest.json --target ./restored.sqlite
```

Use `--hmac-key-file <path>` instead of the environment variable when preferred. The key is never written to the manifest or output.

- Backup runs `PRAGMA integrity_check` and `PRAGMA foreign_key_check` on source and copy, compares table names and row counts, creates files with mode `0600`, signs the manifest with HMAC-SHA256, fsyncs, and renames atomically.
- Format is `agentguard-local-backup-v2` with `hmacAlgorithm: "HMAC-SHA256"`. Schema version 10 includes the enterprise, monitoring, SAML, SCIM Groups, contract, usage, billing, AI security, and session SSO provenance tables. Migration 0010 adds columns to `organization_members` without adding a table; migration 0014 adds `session_auth_methods`, which records the successful OIDC/SAML method used for a session.
- Restore verifies the manifest shape and HMAC first, then file size, SHA-256, SQLite integrity, foreign keys, schema version, table list, and row counts. It copies to a mode-0600 temporary file, re-verifies, and atomically replaces the target. Existing targets require `--force`.

## Production backup and recovery requirements

Operators still must define recovery point/time objectives, choose Cloudflare D1 Time Travel or another provider backup, document restore approval and evidence, run a non-production restore drill covering users, organizations, assessments, audit logs, archives, chat, MFA/SSO/API key/SCIM/SIEM configuration, and decide how append-only audit data interacts with legal retention.

## Staging readiness

```sh
npm run readiness:staging -- --config wrangler.jsonc --env-file .dev.vars
```

Checks:

- D1: top-level `DB`, non-placeholder name, valid UUID format, and rejection of preview database IDs/names or names containing `preview`.
- Workers AI: binding must be exactly `AI`; model configured; runtime adapter and `env.AI.run` present.
- Cookies: `__Host-` session, MFA, and OIDC cookie names; `makeCookie` includes `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`; HSTS present.
- Email/origin: canonical HTTPS `APP_ORIGIN`, matching `PUBLIC_APP_URL`, valid `EMAIL_FROM` and `EMAIL_API_KEY`, valid HTTPS alert webhook if configured.
- Enterprise: valid 32-byte `CREDENTIAL_ENCRYPTION_KEY`, `AUDIT_ARCHIVE_HMAC_KEY` of at least 32 characters, valid HTTPS `AI_GATEWAY_URL` if configured.
- Migrations: contiguous files from `0001_platform.sql`, using the configured `migrations_dir`; optional local database check treats missing `d1_migrations` as a blocker `LOCAL_MIGRATIONS_NOT_TRACKED` and reports missing applied files.

The script is static and offline. `ready: true` means all offline checks pass; `remoteVerified` is always `false`. Remote D1 identity, migration state, AI/AI Gateway access, OIDC discovery, SIEM delivery, cookies, and email still require staging verification.

## Deployment checklist

1. Create the intended D1 database and set its real ID in `wrangler.jsonc`.
2. Apply migrations in a controlled environment first, including `0004_enterprise.sql`, `0005_monitoring.sql`, `0006_enterprise_identity_contracts.sql`, `0007_admin_chat_audit_billing.sql`, `0008_organization_mfa_enforcement.sql`, `0009_scim_group_role_mappings.sql`, `0010_scim_manual_role_overrides.sql`, `0011_ai_security.sql`, and `0012_tenant_integrity_and_siem_leases.sql.
3. Set `APP_ORIGIN` (and matching `PUBLIC_APP_URL` if used), `EMAIL_FROM`, `EMAIL_API_KEY`.
4. Generate and set `CREDENTIAL_ENCRYPTION_KEY` and `AUDIT_ARCHIVE_HMAC_KEY`.
5. Configure Workers AI and optionally `AI_GATEWAY_URL` / `AI_GATEWAY_TOKEN`.
6. Configure alert webhook and per-organization SIEM/OIDC/SCIM from the dashboard after deployment.
7. Verify Worker cron triggers are active.
8. Run readiness checks and verify live staging behavior.
9. Complete production backup/restore and incident-response documentation.

## Known limitations

- Production D1 backup is provided as a scheduled GitHub Actions workflow. It requires explicit `D1_DATABASE_NAME`, `D1_DATABASE_ID`, and `D1_BACKUP_R2_BUCKET` variables, verifies the remote database identity before exporting, and uploads a SQL export plus checksum and manifest to the configured R2 bucket. Configure R2 lifecycle/retention and access controls; restore remains an operator-controlled procedure and never overwrites production automatically.
- OIDC provider interoperability depends on the provider's discovery document, JWKS, and verified email claims.
- SCIM bulk operations are implemented for User and Group resources with operation limits, partial failures, and bulkId handling. SCIM cannot remove or deactivate an owner. SCIM group-to-role mappings can grant admin, analyst, or viewer only and never change an owner. Password change is implemented.
- Organization-controlled chat auditing is implemented and disabled by default; access requires an administrator role and a recorded reason.
- Stripe billing webhooks can be received and verified when configured; manual enterprise invoicing remains supported.
- Audit logs and archives have no deletion workflow.
- Organization-wide MFA enforcement blocks password-authenticated sessions without local MFA. Only the current session created by successful OIDC/SAML authentication for the same organization can use the SSO exception while its matching identity remains active; an SSO-linked user signing in with a password is still required to complete local MFA. Customers must enforce MFA at their IdP; AgentGuard does not independently normalize provider-specific MFA assurance claims.
- Local tests and checks do not replace staging verification against Cloudflare services.
