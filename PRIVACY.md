# Privacy and data handling

This is a technical summary, not legal advice. Production operators must review applicable privacy laws and contracts.

## Data stored

- Account data: user ID, email, display name, password hash, creation, last-login and disabled timestamps, MFA secret ciphertext and recovery-code hashes, and session/reset records with hashed tokens.
- Organization data: organization ID, name, timestamps, assessment and chat retention days, memberships, roles, invitations (email, role, hashed token, expiry/accepted times, inviter reference), and SCIM identity mappings.
- Assessment data: organization ID, creator reference, outcome, severity, sanitized findings JSON, rule version, and timestamp. Original submitted configuration is analyzed in memory and is not stored.
- Audit data: organization ID, actor reference, event type, bounded metadata, and timestamp. Audit logs are append-only. Archives contain copies of older events, the window, SHA-256 digest, HMAC-SHA256 signature, and creator reference.
- Chat history: for users with `chat:use`, conversation title, timestamps, expiry, and message content, scoped to the owning user and organization. Organization-controlled chat auditing is disabled by default; when enabled, authorized administrators can access it only with a recorded reason.
- Enterprise configuration: OIDC provider settings with encrypted client secret, SCIM token metadata with hashed tokens, API key metadata with hashed tokens, SIEM webhook URL with encrypted signing secret, and security-event outbox metadata. Outbox rows contain event type, organization/actor references, timestamps, attempt counts, and sanitized error codes; they never contain request bodies, emails, tokens, or audit metadata payloads.
- Billing webhook events: provider, event ID, event type, organization reference, received/processed timestamps, status, and payload hash for idempotency. No payment card or customer payment data is stored.
- Rate-limit data: hashed key, time window, counter, and expiry.

## Retention and cleanup

- Sessions expire after seven days. Password resets expire after 30 minutes and are consumed once. Invitations expire after seven days; accepted invitations are removed after 30 days. MFA challenges expire after five minutes. OIDC login states expire after ten minutes. Expired rate-limit rows are removed.
- The Worker scheduled handler runs cleanup every 15 minutes. It removes expired sessions, resets, invitations, MFA challenges, OIDC states, and rate-limit rows; removes delivered/skipped outbox rows after 30 days and dead-letter rows after 180 days; and removes expired chat history for all organizations, including inactive users and removed members.
- Assessors can also run an owner/admin purge in the dashboard. Assessments expire according to organization retention (default 365 days, range 1-3650 days). Chat retention defaults to 30 days and can be set by organization from 1 to 365 days.
- Audit logs and archives are retained indefinitely by default, including after organization deletion and account deletion. Actor/creator references are set to null when a user is deleted. Archive deletion is not supported.
- Organization deletion removes the organization record, memberships, assessments, invitations, chat history, API keys, SCIM tokens, SSO configuration, and SIEM configuration. Audit logs and archives remain under the former organization ID.
- Account deletion removes the user account, sessions, resets, MFA data, memberships, and chat history. Assessments, invitations, and audit events remain with null creator/inviter/actor references where applicable.

## User and administrator controls

- Users can export account data (`GET /api/account/export`), view and revoke sessions, change password, enable/disable TOTP MFA, and view or regenerate recovery codes once.
- Users can delete their account with password confirmation and `confirm: "DELETE"`. Owners must transfer ownership first.
- Owners/admins can manage members, invitations, ownership transfer, organization deletion, API keys, SCIM tokens, OIDC SSO, SIEM webhook delivery, retention settings, audit archives, and organization data export/purge with step-up authentication where required.
- Users with `chat:use` can delete their own saved conversations.

## External processors and configuration

- Cloudflare Workers, Workers AI, and D1 host and process application data. Optional Cloudflare AI Gateway receives chat prompts when `AI_GATEWAY_URL` is configured; Workers AI is the fallback.
- Resend processes email addresses and email content if configured.
- Optional security alert and SIEM webhooks receive sanitized event metadata. SIEM payloads contain event type, severity, timestamp, event ID, and organization ID, with secret redaction and no audit metadata. Without configuration, alerts are skipped and outbox events are marked skipped.
- OIDC identity providers receive authentication requests and return identity claims if an organization configures SSO. Client secrets are encrypted at rest.
- No analytics or advertising integration is included. A verified Stripe billing webhook receiver with idempotency tracking is available for enterprise contract provisioning when configured.
