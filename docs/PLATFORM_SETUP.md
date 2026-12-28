# AgentGuard Global platform setup

## Architecture

The application is a Cloudflare Worker with static assets in `public/`, API logic in `src/platform.ts`, security primitives in `src/security.ts`, deterministic checks in `src/assessment.ts`, Cloudflare Workers AI, and Cloudflare D1. SQL migrations live in `migrations/`. The Worker does not invoke customer tools, fetch customer targets, or change external systems.

## Security design

Passwords are hashed with per-password random salts using Web Crypto PBKDF2-HMAC-SHA-256 (210,000 iterations). The server issues 256-bit random session tokens and stores only SHA-256 digests in D1. Sessions expire after seven days; login replaces the presented session, password reset revokes all sessions, and logout deletes the current session. Cookies are `Secure`, `HttpOnly`, `SameSite=Strict`, and `Path=/`.

The `/api/session` response supplies a CSRF nonce held only in JavaScript memory. State-changing endpoints require both an exact same-origin `Origin` and a matching `X-CSRF-Token`. Configure `APP_ORIGIN` to the canonical deployment origin. API JSON payloads are size-limited, and server-side validation is authoritative.

Reset/invitation links use cryptographically random tokens; only hashes are persisted. Link tokens are placed in URL fragments, removed from browser history after page startup, and are not sent in the initial HTTP request. Resets expire after 30 minutes and are consumed once; invitations expire after seven days and are accepted only by an authenticated user whose email matches the invite. Password-reset responses do not reveal account existence. A Resend API integration sends email server-side. If email is not configured, reset requests still return a generic response and no reset token is exposed; invitation requests fail safely.

Persistent throttles use a hash of the trusted `CF-Connecting-IP`, action, and (where appropriate) account identity. User-provided forwarding headers are ignored. Configure Cloudflare edge protections and monitor D1/storage capacity for production traffic.

## Roles

| Capability | Owner | Admin | Analyst | Viewer |
| --- | --- | --- | --- | --- |
| Read organization details | Yes | Yes | Yes | Yes |
| Change organization settings | Yes | Yes | No | No |
| List/manage members | Yes | Yes, except owner/admin restrictions | No | No |
| Create assessments | Yes | Yes | Yes | No |
| Read/export assessments | Yes | Yes | Yes | Yes |
| Read audit log | Yes | Yes | No | No |
| Use AI assistant | Yes | Yes | Yes | No |

The API looks up organization membership for each organization-scoped request. IDs, roles, and permissions supplied by a browser are never trusted. Report/detail queries include both the requested object ID and organization ID.

## Tenant and data boundaries

The D1 schema has explicit foreign keys and organization membership relationships. The only persisted assessment payload is the deterministic assessment result, containing rule status, explanations, recommendations, paths, and limitations; the original config is never inserted or logged. Assessment results redact candidate secret values. Chat messages remain in browser memory and are submitted only to the authenticated organization's chat route; no chat history is persisted or provided to the model from D1. The assistant receives only its security prompt and the current request messages.

Audit rows contain actor, organization, event, timestamp, and bounded safe metadata. Triggers reject audit row updates and deletes. Application routes expose audit events only to owner/admin roles. Avoid adding sensitive user input or secrets to audit metadata.

## D1 setup and migrations

1. Create a D1 database and note the real ID Wrangler returns:

   ```sh
   npx wrangler d1 create agentguard-db
   ```

2. Add the actual database name and ID under `d1_databases` in `wrangler.jsonc`, using binding `DB` and migrations directory `migrations`. `wrangler.jsonc` intentionally contains no fabricated Cloudflare ID. If using `npm run e2e:dev`, copy the same binding to `wrangler.e2e.jsonc`.
3. Apply locally:

   ```sh
   npx wrangler d1 migrations apply agentguard-db --local
   ```

4. For a separately provisioned remote database, apply with `--remote` only when intentionally operating on that database. Never run this command against production without the organization's deployment approval.

The initial migration creates users, organizations, organization memberships, hashed sessions, password resets, invitations, assessments, audit logs, persistent rate limits, indexes, constraints, and append-only audit triggers. Keep future schema changes in new numbered migration files; do not edit an already-applied migration.

### Dedicated Preview database

The Worker Preview configuration maps `DB` to the dedicated `agentguard-preview-db` database under `previews.d1_databases` in `wrangler.jsonc`; it does not add a D1 binding to the top-level production configuration. The separate `wrangler.preview-migrations.jsonc` file exposes that same database to Wrangler migrations as `PREVIEW_DB`. When intentionally ready to initialize/update the Preview database, run:

```sh
npx wrangler d1 migrations apply agentguard-preview-db --remote --config wrangler.preview-migrations.jsonc
```

This command targets the remote Preview D1 database. Do not run it until explicitly authorized.

## Local development

Requirements: Node.js 22+, npm, Wrangler, D1, and Workers AI access.

```sh
npm ci
cp .dev.vars.example .dev.vars
# Add the real D1 binding to wrangler.jsonc before starting the API.
npx wrangler d1 migrations apply agentguard-db --local
npm run dev
```

Local Worker URL defaults to `http://localhost:8787`; set `APP_ORIGIN` to exactly that origin in `.dev.vars`. Local Workers AI usage may require Wrangler login and may incur account usage. `.dev.vars` is gitignored.

## Configuration and secrets

Public/non-secret runtime configuration:

- `APP_ORIGIN`: exact canonical origin for state-changing Origin checks; required for production.
- `PUBLIC_APP_URL`: optional public base URL for reset/invitation links; defaults to request origin.
- `EMAIL_FROM`: verified sender identity configured with Resend.

Private server-only secret:

- `EMAIL_API_KEY`: Resend API key. Configure hosted deployments with `npx wrangler secret put EMAIL_API_KEY`. For local development, set it only in ignored `.dev.vars`. It is never included in browser assets, model prompts, or audit events.

No Cloudflare account IDs, D1 IDs, credentials, or API keys are committed. Set `PUBLIC_APP_URL` and `APP_ORIGIN` to HTTPS production origins before real users are invited.

## Email provider

Create a Resend account, verify the sender domain/address, set `EMAIL_FROM`, then configure `EMAIL_API_KEY` as a Worker secret. The integration uses Resend's server-side email endpoint with tokenized, expiring links. Failed delivery deletes the just-created reset/invitation row and does not expose a link/token. Provider responses and request bodies are not logged.

## Testing and checks

```sh
npm test
npm run check
```

The Vitest suite exercises password hashing, role policy, assessment evidence/redaction, unauthenticated access, cross-tenant denial, origin checks, and frontend rendering safety without a live Cloudflare account or email provider. `npm run check` type-checks and runs `wrangler deploy --dry-run`.

## Deployment preparation

Before a real deployment, configure the D1 binding using its actual database ID, apply migrations to the intended database, bind Workers AI, set `APP_ORIGIN` and `PUBLIC_APP_URL`, configure `EMAIL_FROM`, add `EMAIL_API_KEY` as a Worker secret, and verify HTTPS/cookie behavior. Review data retention, Cloudflare account limits, backups, incident response, and provider terms for the intended organization. This repository's checks do not deploy.

Current intentional limitations: no SSO/MFA, user-driven account deletion, ownership transfer, invitation management/revocation UI, assessment deletion/retention UI, or persistent chat conversations. Comprehensive D1-backed integration coverage for account reset, invitation, concurrency, and every role/action combination remains necessary before a commercial production launch. The assessment engine is a static configuration review, not an external penetration test. The app does not claim production certification.
