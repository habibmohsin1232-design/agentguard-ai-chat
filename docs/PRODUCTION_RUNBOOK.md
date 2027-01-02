# AgentGuard Global — Production Launch Runbook

This is the operator checklist for taking the platform from tested code to a live Cloudflare environment. It deliberately separates code readiness from live-provider verification.

**Current repository state:** the production D1 binding is intentionally absent from the top-level `wrangler.jsonc`. The D1 database ID currently present under `previews.d1_databases` is a dedicated Preview database and must never be reused as Production. No production D1 migration, Worker deployment, email delivery, or live identity-provider verification is performed by this repository's CI checks.

## 1. Required Cloudflare resources

Create these resources in the intended Cloudflare account before configuring the repository:

- A dedicated production D1 database.
- A dedicated non-production/Preview D1 database (keep it separate from Production).
- A Workers AI binding for the Worker.
- A private R2 bucket dedicated to D1 backups.
- A Worker deployment/environment for the intended production hostname.
- Optional Cloudflare Access self-hosted application only when the whole Worker should be protected by an Access edge policy. Do not put a public multi-tenant SaaS login behind an Access policy that excludes your customers.

Create a D1 database using Wrangler, then copy its returned database ID from the Cloudflare output:

```sh
npx wrangler d1 create agentguard-production-db
```

Add a **top-level** D1 binding to `wrangler.jsonc` using the exact database name and ID returned by Cloudflare:

```jsonc
"d1_databases": [
  {
    "binding": "DB",
    "database_name": "agentguard-production-db",
    "database_id": "<REAL-PRODUCTION-D1-UUID>",
    "migrations_dir": "migrations"
  }
]
```

Keep the existing `previews.d1_databases` block separate and unchanged. Do not paste a Preview ID into the top-level Production binding. Do not commit a guessed or placeholder ID.

The top-level `ai.binding` must remain `AI`. The Worker also requires the static-asset binding named `ASSETS`.

## 2. Configure Worker variables and secrets

Use the Cloudflare Dashboard or Wrangler's secret/variable commands for the Production Worker. Never put actual secrets in Git, `.dev.vars.example`, `wrangler.jsonc`, issue comments, chat, or build logs.

Required runtime configuration:

| Name | Type | Requirement |
| --- | --- | --- |
| `APP_ORIGIN` | Variable | Exact canonical HTTPS origin used by the app, e.g. `https://app.example.com`, with no path or trailing slash |
| `PUBLIC_APP_URL` | Variable | Set to the same canonical HTTPS origin |
| `EMAIL_FROM` | Variable | Verified sender address in the configured email provider |
| `EMAIL_API_KEY` | Secret | Resend API key for password reset and invitation mail |
| `CREDENTIAL_ENCRYPTION_KEY` | Secret | 32 random bytes, Base64 or Base64URL encoded; required for MFA, OIDC client secrets, and SIEM signing secrets |
| `AUDIT_ARCHIVE_HMAC_KEY` | Secret | At least 32 random characters; required for signed audit archive creation and verification |
| `PLATFORM_ADMIN_TOKEN` | Optional secret | High-entropy `agp_` token for trusted operator-managed external-invoice contract administration; never expose to customers or browser code |

Generate the two application cryptographic keys locally. Do not paste their output into a repository file:

```sh
openssl rand -base64 32
openssl rand -hex 32
```

Use the first output for `CREDENTIAL_ENCRYPTION_KEY` and the second for `AUDIT_ARCHIVE_HMAC_KEY`. Store them in the organization's approved secret manager as well as the Cloudflare Worker secret store. Back up the encryption key securely: changing it without a planned key-rotation/migration procedure makes existing encrypted provider credentials unreadable.

Example secret commands (run locally in a trusted terminal; the CLI prompts for the secret value):

```sh
npx wrangler secret put EMAIL_API_KEY
npx wrangler secret put CREDENTIAL_ENCRYPTION_KEY
npx wrangler secret put AUDIT_ARCHIVE_HMAC_KEY
# For external-invoice contract operations, generate and store a separate token:
printf 'agp_%s\\n' "$(openssl rand -hex 32)"
npx wrangler secret put PLATFORM_ADMIN_TOKEN
```

Set `APP_ORIGIN`, `PUBLIC_APP_URL`, and `EMAIL_FROM` as Worker variables. If using Cloudflare Access as an additional edge gate, set all three:

- `CF_ACCESS_REQUIRED=true`
- `CF_ACCESS_TEAM_DOMAIN=https://<team-name>.cloudflareaccess.com`
- `CF_ACCESS_AUD=<the Access application's AUD tag>`

The Access application must cover the deployed Worker hostname, and its signing algorithm must be RS256. The Access gate is optional for a public SaaS deployment; when configured, incomplete settings fail closed. AgentGuard login, organization membership and role authorization remain required regardless of Access.

Optional settings must only be added when the corresponding service has been created and tested:

- `AI_GATEWAY_URL` and `AI_GATEWAY_TOKEN`: optional Cloudflare AI Gateway; Workers AI is the fallback.
- `SECURITY_ALERT_WEBHOOK_URL` and `SECURITY_ALERT_WEBHOOK_TOKEN`: optional HTTPS security-alert receiver.
- `STRIPE_WEBHOOK_SECRET` and the `STRIPE_PRICE_ENTERPRISE_*` variables: optional verified billing integration. Paid entitlements are granted only by configured Stripe Price IDs and paid/active subscription evidence.
- `PLATFORM_ADMIN_TOKEN`: optional for external invoices. Customers can only read contract status; the platform operator uses `PUT|DELETE /api/platform/orgs/{organizationId}/contract` with the token as a Bearer credential. Audit entries identify the actor as the platform system (null user), and the token must remain a Worker secret.
- `CHAT_RETENTION_DAYS` and `AUDIT_ARCHIVE_AFTER_DAYS`: optional retention overrides.

## 3. Configure GitHub Production environment

Create a GitHub Environment named `production`. Add only the following protected environment secrets/variables:

| GitHub Environment value | Kind | Used by |
| --- | --- | --- |
| `CLOUDFLARE_API_TOKEN` | Secret | D1 migration and backup workflows |
| `CLOUDFLARE_ACCOUNT_ID` | Variable | D1 migration and backup workflows |
| `D1_DATABASE_NAME` | Variable | Exact Production D1 name |
| `D1_DATABASE_ID` | Variable | Exact Production D1 UUID |
| `D1_BACKUP_R2_BUCKET` | Variable | Private R2 backup bucket name |
| `D1_BACKUP_PREFIX` | Optional variable | Object prefix; defaults to `d1-backups` |

Use a Cloudflare API token with only the permissions needed for the intended D1 and R2 operations. Add required reviewers to the GitHub Production environment when available. Do not expose production secrets to Preview workflows.

The Production migration workflow is manual-only, accepts the exact confirmation text `APPLY PRODUCTION MIGRATIONS`, and only runs from `agentguard-platform-completion-v1`. It checks the configured database name and UUID against Cloudflare before applying migrations. It is not run by this runbook automatically.

## 4. Validate the code and configuration before staging

Run these checks on the release branch:

```sh
npm ci
npm test
npm run test:migrations
npm run test:e2e
npm run check
npm run readiness:staging -- --config wrangler.jsonc --env-file .dev.vars
```

The offline readiness command must report `ready: true` and no blockers. It validates the top-level D1 binding, Workers AI binding, cookie/HSTS implementation, email/origin configuration, cryptographic keys, Cloudflare Access configuration (when enabled), minute cron/outbox processing, quarter-hour scheduled maintenance, and contiguous migration files.

This readiness result is static only. It does not make requests to Cloudflare and cannot prove that a secret is valid, D1 is reachable, an email is delivered, or a provider accepts the configuration.

## 5. Stage with a separate Preview database

1. Configure a dedicated Preview Worker API token and the `CLOUDFLARE_ACCOUNT_ID` variable in a Preview-only GitHub environment/secret scope.
2. Apply Preview migrations only to the dedicated Preview D1 database using the manual Preview migration workflow and its confirmation checkbox.
3. Deploy the Preview Worker using the manual Preview workflow.
4. Verify the Worker is using the Preview database, not Production.
5. Run the read-only HTTPS smoke check against the Preview URL:

```sh
STAGING_APP_URL=https://<preview-hostname> npm run smoke:staging -- --allow-live
```

The smoke command requires the explicit `--allow-live` flag. It sends only unauthenticated `GET /` and `GET /api/health` requests; it does not create accounts, write to D1, invoke third-party providers, or send email. It checks that the database health is `ok`, the dashboard HTML is served, and baseline security headers are present.

Then complete manual staging acceptance using test-only accounts and test-only organizations:

- Registration, verified email delivery, login, logout, password reset and session revocation.
- TOTP setup, recovery-code one-time use, replay rejection, step-up and organization MFA enforcement.
- Owner/Admin/Analyst/Viewer authorization, invitation acceptance/revocation, ownership transfer, account/organization export and deletion.
- Cross-organization read/write denial for assessments, reports, chat, monitoring assets, AI assets, findings, traces, incidents, API keys, audit logs and SCIM.
- Assessment history/export, audit log pagination/export, archive integrity verification, retention and scheduled cleanup.
- OIDC and SAML with the real test identity provider; SCIM Users and Groups with a test provisioning client.
- SIEM delivery, HMAC verification, retries/dead-letter handling, alert receiver behavior, and Stripe signature/idempotency only when those integrations are enabled.
- Customer-managed AI discovery collector and runtime evidence ingestion from an explicitly authorized test environment. Confirm that new discovered assets remain unsanctioned until an Owner/Admin approves them.
- Human approval request lifecycle. Confirm requests do not run customer tools by themselves; gateway enforcement requires the customer's own integration and explicit authorization.

Do not use real customer secrets, production accounts, or unapproved customer systems in this stage.

## 6. Verify backup and recovery before Production

The D1 backup workflow runs daily at 03:00 UTC and can also be started manually. It requires the Production environment values listed above. It verifies the remote D1 name/UUID, exports SQL, creates a SHA-256 checksum and manifest, uploads all three objects to R2, downloads them again, and verifies the copied export/checksum/manifest.

Before enabling the schedule:

- Make the R2 bucket private; do not enable public object access.
- Apply an approved lifecycle/retention policy and restrict read/write access.
- Confirm backup objects are visible only to authorized operators.
- Verify the GitHub Production environment can read the necessary Cloudflare secrets/variables.
- Run the backup workflow once manually and confirm it succeeds.
- Perform a restore drill into an isolated non-production D1 database. Verify row counts, application health, organization separation, assessment/report history and append-only audit records. Record the operator, time, source backup manifest and restore result.

The backup workflow does not automatically restore or overwrite any database. Decide and document RPO/RTO and the approval process for production recovery.

## 7. Production migration and release gates

Do not proceed until all of the following are true:

- The Production D1 database is separately provisioned and its exact ID is configured in the top-level `DB` binding.
- All migrations have passed against Preview and an isolated restore/upgrade test.
- The offline readiness check has no blockers.
- The deployed Preview health smoke check passes.
- Identity, authorization, cross-tenant, retention, email and any enabled integration acceptance checks pass in staging.
- The R2 backup workflow is configured and a restore drill is documented.
- Production environment protection, incident contacts, privacy/retention policy and rollback/restore ownership are agreed.

Only after explicit release approval should an operator run the Production D1 migration workflow using its confirmation input. Verify the remote database ID and migration list immediately before execution. Then deploy the Worker through the separately approved release procedure and re-run the HTTPS smoke check against the production hostname.

**This repository change does not apply Production migrations or deploy the Worker.** A passing CI run proves the checked code passes the configured automated suite; it is not a substitute for these live Cloudflare and provider checks.

## 8. Known product boundaries

- Assessments are deterministic, read-only configuration reviews, not external penetration tests.
- Monitoring and AI discovery are collector/event-driven; AgentGuard does not autonomously scan customer networks or intercept all AI traffic.
- AI Gateway controls remain advisory unless the customer's own gateway/integration enforces them after explicit authorization and human approval.
- OIDC, SAML, SCIM, email, SIEM, Stripe, Workers AI model output, D1 behavior, Cloudflare edge controls and scheduled execution require live staging verification.
- No production certification or compliance attestation is implied by passing tests.
