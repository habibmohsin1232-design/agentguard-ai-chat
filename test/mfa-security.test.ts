import { describe, expect, it } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { totpCode } from "../src/mfa";
import { APP_ORIGIN, DEFAULT_PASSWORD, apiRequest, createTestEnv, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

function cookieValue(response: Response, name: string): string {
	const header = response.headers.get("set-cookie") ?? "";
	const match = new RegExp(`${name}=([^;,]+)`).exec(header);
	return match?.[1] ?? "";
}

async function login(email: string, password: string, test: ReturnType<typeof createTestEnv>) {
	return handlePlatformRequest(apiRequest("/api/login", { body: { email, password } }), test.env, test.ctx as never);
}

async function startMfaLogin(email: string, password: string, test: ReturnType<typeof createTestEnv>) {
	const response = await login(email, password, test);
	expect(response.status).toBe(202);
	expect((await response.json() as { mfaRequired: boolean }).mfaRequired).toBe(true);
	return cookieValue(response, "__Host-agentguard_mfa");
}

async function submitMfa(challenge: string, body: Record<string, unknown>, test: ReturnType<typeof createTestEnv>) {
	return handlePlatformRequest(apiRequest("/api/login/mfa", {
		body,
		headers: { Cookie: `__Host-agentguard_mfa=${challenge}` }
	}), test.env, test.ctx as never);
}

describe("MFA, step-up authentication, and session security", () => {
	it("enables MFA, enforces TOTP replay protection, and consumes recovery codes once", async () => {
		const test = createTestEnv();
		try {
			const user = await seedUser(test.db, { email: "mfa-user@example.test" });
			const org = seedOrganization(test.db, { name: "MFA Org" });
			seedMembership(test.db, org.id, user.id, "owner");
			const session = await seedSession(test.db, { userId: user.id, organizationId: org.id, token: "mfa-session", csrf: "mfa-csrf" });
			const call = (path: string, body?: unknown, method?: string) => handlePlatformRequest(apiRequest(path, { session, method, body }), test.env, test.ctx as never);

			const status = await call("/api/account/mfa");
			expect(status.status).toBe(200);
			expect(await status.json()).toMatchObject({ enabled: false, recoveryCodesRemaining: 0, encryptionConfigured: true });

			expect((await call("/api/account/mfa/setup", { password: "wrong-password" })).status).toBe(403);
			const setup = await call("/api/account/mfa/setup", { password: DEFAULT_PASSWORD });
			expect(setup.status).toBe(200);
			const setupBody = await setup.json() as { secret: string; otpauthUri: string; account: string };
			expect(setupBody.secret).toMatch(/^[A-Z2-7]{20,}$/);
			expect(setupBody.otpauthUri).toContain("otpauth://totp/");
			expect(setupBody.account).toBe("mfa-user@example.test");
			const stored = test.db.query<Record<string, unknown>>("SELECT secret_encrypted, enabled, last_used_step FROM user_mfa WHERE user_id = ?", user.id)[0];
			expect(JSON.stringify(stored)).not.toContain(setupBody.secret);
			expect(stored.enabled).toBe(0);

			expect((await call("/api/account/mfa/confirm", { code: "000000" })).status).toBe(400);
			const step = Math.floor(Date.now() / 1000 / 30);
			const code = await totpCode(setupBody.secret, step);
			expect(code).toMatch(/^\d{6}$/);
			const confirm = await call("/api/account/mfa/confirm", { code });
			expect(confirm.status).toBe(200);
			const confirmBody = await confirm.json() as { enabled: boolean; recoveryCodes: string[] };
			expect(confirmBody.enabled).toBe(true);
			expect(confirmBody.recoveryCodes).toHaveLength(10);
			expect(confirmBody.recoveryCodes.every(item => /^[A-Z0-9]{5}-[A-Z0-9]{5}$/.test(item))).toBe(true);
			expect(test.db.query<{ enabled: number }>("SELECT enabled FROM user_mfa WHERE user_id = ?", user.id)[0].enabled).toBe(1);
			expect(test.db.query("SELECT COUNT(*) AS count FROM mfa_recovery_codes WHERE user_id = ?", user.id)[0].count).toBe(10);
			expect((await call("/api/account/mfa/confirm", { code })).status).toBe(409);
			expect((await call("/api/account/mfa/setup", { password: DEFAULT_PASSWORD })).status).toBe(409);

			// Password login must now stop at the MFA challenge.
			const challenge = await startMfaLogin(user.email, DEFAULT_PASSWORD, test);
			expect(challenge).not.toBe("");
			expect((await submitMfa(challenge, { code: "000000" }, test)).status).toBe(401);
			const wrongChallenge = await submitMfa(challenge, { code: "123456" }, test);
			expect(wrongChallenge.status).toBe(401);
			const loginStep = Math.floor(Date.now() / 1000 / 30) + 1;
			const loginCode = await totpCode(setupBody.secret, loginStep);
			const completed = await submitMfa(challenge, { code: loginCode }, test);
			expect(completed.status).toBe(200);
			const completedBody = await completed.json() as { csrfToken: string; mfaMethod: string };
			expect(completedBody.mfaMethod).toBe("totp");
			expect(completedBody.csrfToken).toBeTruthy();
			expect(cookieValue(completed, "__Host-agentguard_session")).not.toBe("");
			// The challenge is single-use.
			expect((await submitMfa(challenge, { code: loginCode }, test)).status).toBe(401);

			// The same TOTP time step cannot be replayed on a new challenge.
			const replayChallenge = await startMfaLogin(user.email, DEFAULT_PASSWORD, test);
			expect((await submitMfa(replayChallenge, { code: loginCode }, test)).status).toBe(401);

			// Recovery codes work once and are consumed.
			const recoveryCode = confirmBody.recoveryCodes[0];
			const recoveryChallenge = await startMfaLogin(user.email, DEFAULT_PASSWORD, test);
			const recovery = await submitMfa(recoveryChallenge, { recoveryCode }, test);
			expect(recovery.status).toBe(200);
			expect((await recovery.json() as { mfaMethod: string }).mfaMethod).toBe("recovery");
			const reuseChallenge = await startMfaLogin(user.email, DEFAULT_PASSWORD, test);
			expect((await submitMfa(reuseChallenge, { recoveryCode }, test)).status).toBe(401);
			const remaining = await call("/api/account/mfa");
			expect(await remaining.json()).toMatchObject({ enabled: true, recoveryCodesRemaining: 9 });

			// Concurrent requests must not bypass the per-challenge five-attempt cap.
			const burstChallenge = await startMfaLogin(user.email, DEFAULT_PASSWORD, test);
			const burst = await Promise.all(Array.from({ length: 10 }, () => submitMfa(burstChallenge, { code: "000000" }, test)));
			const burstBodies = await Promise.all(burst.map(async response => ({ status: response.status, body: await response.json() as { error?: string } })));
			expect(burstBodies.filter(item => item.status === 401 && item.body.error === "Invalid MFA code").length).toBeLessThanOrEqual(5);
			expect(burstBodies.some(item => item.status === 429 || item.body.error === "MFA challenge is invalid or expired")).toBe(true);
		} finally {
			test.cleanup();
		}
	});

	it("requires fresh step-up, revokes sessions, changes passwords, and disables MFA", async () => {
		const test = createTestEnv();
		try {
			const user = await seedUser(test.db, { email: "stepup-user@example.test" });
			const org = seedOrganization(test.db, { name: "Step-up Org" });
			seedMembership(test.db, org.id, user.id, "owner");
			const primary = await seedSession(test.db, { userId: user.id, organizationId: org.id, token: "primary-session", csrf: "primary-csrf" });
			const second = await seedSession(test.db, { userId: user.id, organizationId: org.id, token: "second-session", csrf: "second-csrf" });
			const third = await seedSession(test.db, { userId: user.id, organizationId: org.id, token: "third-session", csrf: "third-csrf" });
			const callAs = (session: { token: string; csrf: string }, path: string, body?: unknown, method?: string) =>
				handlePlatformRequest(apiRequest(path, { session, method, body }), test.env, test.ctx as never);

			const setup = await callAs(primary, "/api/account/mfa/setup", { password: DEFAULT_PASSWORD });
			const { secret } = await setup.json() as { secret: string };
			const code = await totpCode(secret, Math.floor(Date.now() / 1000 / 30));
			const confirm = await callAs(primary, "/api/account/mfa/confirm", { code });
			const { recoveryCodes } = await confirm.json() as { recoveryCodes: string[] };

			// Expire step-up freshness on the second session.
			test.db.execute("UPDATE sessions SET step_up_at = ? WHERE id = ?", Math.floor(Date.now() / 1000) - 3600, second.sessionId);
			const stale = await callAs(second, "/api/orgs/" + org.id + "/api-keys", { name: "Blocked key", scopes: ["org:read"] });
			expect(stale.status).toBe(403);
			expect((await stale.json() as { error: string }).error).toMatch(/Step-up/);
			expect((await callAs(second, "/api/account/step-up", { password: "wrong", code: recoveryCodes[0] })).status).toBe(403);
			expect((await callAs(second, "/api/account/step-up", { password: DEFAULT_PASSWORD, code: "000000" })).status).toBe(400);
			const stepUp = await callAs(second, "/api/account/step-up", { password: DEFAULT_PASSWORD, code: recoveryCodes[0] });
			expect(stepUp.status).toBe(200);
			const steppedUp = await callAs(second, "/api/orgs/" + org.id + "/api-keys", { name: "Allowed key", scopes: ["org:read"] });
			expect(steppedUp.status).toBe(201);

			// Session listing and revocation.
			const sessions = await callAs(primary, "/api/account/sessions");
			expect(sessions.status).toBe(200);
			const list = (await sessions.json() as { sessions: Array<{ id: string; current: boolean }> }).sessions;
			expect(list).toHaveLength(3);
			expect(list.filter(item => item.current)).toHaveLength(1);
			expect((await callAs(primary, `/api/account/sessions/${second.sessionId}`, {}, "DELETE")).status).toBe(400);
			const revoked = await callAs(primary, `/api/account/sessions/${third.sessionId}`, { confirm: true }, "DELETE");
			expect(revoked.status).toBe(200);
			expect((await handlePlatformRequest(apiRequest("/api/account/mfa", { session: third }), test.env, test.ctx as never)).status).toBe(401);
			expect((await callAs(primary, "/api/account/sessions", { confirm: true }, "DELETE")).status).toBe(200);
			expect((await handlePlatformRequest(apiRequest("/api/account/mfa", { session: second }), test.env, test.ctx as never)).status).toBe(401);
			expect((await handlePlatformRequest(apiRequest("/api/account/mfa", { session: primary }), test.env, test.ctx as never)).status).toBe(200);

			// Password change requires step-up, validates password rules, and revokes other sessions.
			const extra = await seedSession(test.db, { userId: user.id, organizationId: org.id, token: "extra-session", csrf: "extra-csrf" });
			expect((await callAs(primary, "/api/account/password", { currentPassword: "wrong", newPassword: "new-password-123456" })).status).toBe(403);
			expect((await callAs(primary, "/api/account/password", { currentPassword: DEFAULT_PASSWORD, newPassword: "short" })).status).toBe(400);
			expect((await callAs(primary, "/api/account/password", { currentPassword: DEFAULT_PASSWORD, newPassword: DEFAULT_PASSWORD })).status).toBe(400);
			const changed = await callAs(primary, "/api/account/password", { currentPassword: DEFAULT_PASSWORD, newPassword: "new-password-123456" });
			expect(changed.status).toBe(200);
			expect((await handlePlatformRequest(apiRequest("/api/account/mfa", { session: extra }), test.env, test.ctx as never)).status).toBe(401);
			expect((await login(user.email, DEFAULT_PASSWORD, test)).status).toBe(401);
			expect((await login(user.email, "new-password-123456", test)).status).toBe(202);

			// MFA can only be disabled with password and a valid second factor.
			expect((await callAs(primary, "/api/account/mfa/disable", { password: "wrong", code: "000000" })).status).toBe(403);
			expect((await callAs(primary, "/api/account/mfa/disable", { password: "new-password-123456", code: "000000" })).status).toBe(400);
			const disabled = await callAs(primary, "/api/account/mfa/disable", { password: "new-password-123456", code: recoveryCodes[1] });
			expect(disabled.status).toBe(200);
			expect(await disabled.json()).toMatchObject({ ok: true, enabled: false });
			expect(test.db.query("SELECT COUNT(*) AS count FROM user_mfa WHERE user_id = ?", user.id)[0].count).toBe(0);
			const plainLogin = await login(user.email, "new-password-123456", test);
			expect(plainLogin.status).toBe(200);
			expect((await plainLogin.json() as { csrfToken: string }).csrfToken).toBeTruthy();
			expect(APP_ORIGIN).toBe("https://agentguard.test");
		} finally {
			test.cleanup();
		}
	});
});
