import { describe, expect, it } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { totpCode } from "../src/mfa";
import { apiRequest, createTestEnv, DEFAULT_PASSWORD, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

async function setup() {
  const test = createTestEnv();
  const owner = await seedUser(test.db, { email: "mfa-owner@example.test" });
  const analyst = await seedUser(test.db, { email: "mfa-analyst@example.test" });
  const org = seedOrganization(test.db, { name: "MFA Required Org" });
  const openOrg = seedOrganization(test.db, { name: "Open Org" });
  seedMembership(test.db, org.id, owner.id, "owner");
  seedMembership(test.db, org.id, analyst.id, "analyst");
  seedMembership(test.db, openOrg.id, analyst.id, "analyst");
  const ownerSession = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "mfa-owner-session" });
  const analystSession = await seedSession(test.db, { userId: analyst.id, organizationId: org.id, token: "mfa-analyst-session" });
  return { test, org, openOrg, owner, analyst, ownerSession, analystSession };
}

describe("organization-wide MFA enforcement", () => {
  it("enforces MFA for password accounts and exempts only the current active SSO session", async () => {
    const { test, org, openOrg, analyst, ownerSession, analystSession } = await setup();
    try {
      const call = (session: { token: string; csrf: string }, path: string, body?: unknown, method?: string) =>
        handlePlatformRequest(apiRequest(path, { session, method, body }), test.env, test.ctx as never);

      // Only organization managers can change the setting.
      expect((await call(analystSession, `/api/orgs/${org.id}`, { requireMfa: true }, "PATCH")).status).toBe(403);
      // Non-boolean values are rejected.
      expect((await call(ownerSession, `/api/orgs/${org.id}`, { requireMfa: "yes" }, "PATCH")).status).toBe(400);

      const enabled = await call(ownerSession, `/api/orgs/${org.id}`, { requireMfa: true }, "PATCH");
      expect(enabled.status).toBe(200);
      expect(await enabled.json()).toMatchObject({ require_mfa: true });
      const audit = test.db.query<{ metadata_json: string }>(
        "SELECT metadata_json FROM audit_logs WHERE organization_id = ? AND event_type = 'organization.updated' ORDER BY rowid DESC LIMIT 1",
        org.id
      )[0];
      expect(JSON.parse(audit.metadata_json)).toMatchObject({ require_mfa: true });

      // The owner has no MFA yet, so organization access is blocked until enrollment.
      const blockedOwner = await call(ownerSession, `/api/orgs/${org.id}`);
      expect(blockedOwner.status).toBe(403);
      expect(await blockedOwner.json()).toMatchObject({ mfaEnrollmentRequired: true });

      // Account MFA routes remain reachable so the user can enroll.
      const setupResponse = await call(ownerSession, "/api/account/mfa/setup", { password: DEFAULT_PASSWORD });
      expect(setupResponse.status).toBe(200);
      const { secret } = await setupResponse.json() as { secret: string };
      const step = Math.floor(Date.now() / 1000 / 30);
      const code = await totpCode(secret, step);
      expect(code).toBeTruthy();
      const confirm = await call(ownerSession, "/api/account/mfa/confirm", { code });
      expect(confirm.status).toBe(200);
      expect(await confirm.json()).toMatchObject({ enabled: true });

      // After enrollment the owner can read and change organization settings.
      const allowedOwner = await call(ownerSession, `/api/orgs/${org.id}`);
      expect(allowedOwner.status).toBe(200);
      expect(await allowedOwner.json()).toMatchObject({ require_mfa: true });
      const sessionInfo = await call(ownerSession, "/api/session");
      const sessionBody = await sessionInfo.json() as { mfaEnabled: boolean; mfaEnrollmentRequired: boolean; csrfToken: string };
      expect(sessionBody).toMatchObject({ mfaEnabled: true, mfaEnrollmentRequired: false });
      // /api/session rotates the CSRF token; keep the session object current for later mutations.
      ownerSession.csrf = sessionBody.csrfToken;

      // A password analyst without MFA is blocked for the enforcing organization.
      const blockedAnalyst = await call(analystSession, `/api/orgs/${org.id}/assessments`);
      expect(blockedAnalyst.status).toBe(403);
      expect(await blockedAnalyst.json()).toMatchObject({ mfaEnrollmentRequired: true });
      const analystMfaStatus = await call(analystSession, "/api/account/mfa");
      expect(analystMfaStatus.status).toBe(200);
      const analystSessionInfo = await call(analystSession, "/api/session");
      expect(await analystSessionInfo.json()).toMatchObject({ mfaEnabled: false, mfaEnrollmentRequired: true });

      // Other organizations without the requirement stay accessible.
      expect((await call(analystSession, `/api/orgs/${openOrg.id}`)).status).toBe(200);

      // A linked SSO identity must not exempt a password-authenticated session.
      const now = Math.floor(Date.now() / 1000);
      const ssoIssuer = `saml:${org.id}:https://idp.example.test`;
      test.db.execute(
        "INSERT INTO sso_identities (id, user_id, organization_id, issuer, subject, email, created_at, last_login_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        "mfa-sso-link", analyst.id, org.id, ssoIssuer, "mfa-analyst@example.test", "mfa-analyst@example.test", now, now
      );
      expect((await call(analystSession, `/api/orgs/${org.id}/assessments`)).status).toBe(403);

      // Only a session issued by the successful SSO callback for this organization delegates MFA.
      const ssoSession = await seedSession(test.db, { userId: analyst.id, organizationId: org.id, token: "mfa-sso-session" });
      test.db.execute(
        "INSERT INTO session_auth_methods (session_id, organization_id, protocol, issuer, authenticated_at) VALUES (?, ?, ?, ?, ?)",
        ssoSession.sessionId, org.id, "saml", ssoIssuer, now
      );
      expect((await call(ssoSession, `/api/orgs/${org.id}/assessments`)).status).toBe(200);
      expect(await (await call(ssoSession, "/api/session")).json()).toMatchObject({ mfaEnabled: false, mfaEnrollmentRequired: false });

      // SSO evidence is organization-scoped and cannot satisfy another organization's policy.
      test.db.execute("UPDATE organizations SET require_mfa = 1 WHERE id = ?", openOrg.id);
      expect((await call(ssoSession, `/api/orgs/${openOrg.id}/assessments`)).status).toBe(403);

      // Disabling the linked SSO identity removes the exemption from that SSO session too.
      test.db.execute("UPDATE sso_identities SET disabled_at = ? WHERE id = ?", now, "mfa-sso-link");
      expect((await call(ssoSession, `/api/orgs/${org.id}/assessments`)).status).toBe(403);

      // Disabling the requirement restores access for password accounts.
      const disabled = await call(ownerSession, `/api/orgs/${org.id}`, { requireMfa: false }, "PATCH");
      expect(disabled.status).toBe(200);
      expect(await disabled.json()).toMatchObject({ require_mfa: false });
      expect((await call(analystSession, `/api/orgs/${org.id}/assessments`)).status).toBe(200);
    } finally {
      test.cleanup();
    }
  });
});
