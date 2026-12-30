import { afterEach, describe, expect, it, vi } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { DEFAULT_PASSWORD, apiRequest, createTestEnv, flushContext, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

afterEach(() => {
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

describe("origin and email link safety", () => {
	it("fails closed for missing or invalid APP_ORIGIN on state changes", async () => {
		for (const appOrigin of [null, "invalid", "http://agentguard.test"]) {
			const test = createTestEnv({ appOrigin });
			try {
				const response = await handlePlatformRequest(apiRequest("/api/login", {
					body: { email: "user@example.test", password: DEFAULT_PASSWORD },
					origin: eventOrigin(appOrigin)
				}), test.env, test.ctx as never);
				expect(response.status).toBe(403);
			} finally {
				test.cleanup();
			}
		}
	});

	it("builds password reset links only from the trusted configured origin", async () => {
		const test = createTestEnv({ email: true });
		try {
			const user = await seedUser(test.db, { email: "reset@example.test" });
			const fetchMock = vi.fn(async () => new Response("{}", { status: 200 }));
			vi.stubGlobal("fetch", fetchMock);
			const response = await handlePlatformRequest(apiRequest("/api/forgot-password", {
				body: { email: user.email }
			}), test.env, test.ctx as never);
			expect(response.status).toBe(200);
			await flushContext(test.ctx);
			expect(fetchMock).toHaveBeenCalledTimes(1);
			const payload = JSON.parse(String((fetchMock.mock.calls[0] as unknown[])[1] ? ((fetchMock.mock.calls[0] as unknown[])[1] as RequestInit).body : "{}"));
			expect(payload.html).toContain('href="https://agentguard.test/reset-password#token=');
			expect(payload.html).not.toContain("/reset-password?token=");
			expect(test.db.query("SELECT COUNT(*) AS count FROM password_resets")[0].count).toBe(1);
		} finally {
			test.cleanup();
		}
	});

	it("rejects reset requests and never sends email when the app origin is missing", async () => {
		const test = createTestEnv({ appOrigin: null, email: true });
		try {
			const user = await seedUser(test.db, { email: "no-origin@example.test" });
			const fetchMock = vi.fn(async () => new Response("{}", { status: 200 }));
			vi.stubGlobal("fetch", fetchMock);
			const response = await handlePlatformRequest(apiRequest("/api/forgot-password", {
				body: { email: user.email }
			}), test.env, test.ctx as never);
			expect(response.status).toBe(403);
			await flushContext(test.ctx);
			expect(fetchMock).not.toHaveBeenCalled();
			expect(test.db.query("SELECT COUNT(*) AS count FROM password_resets")[0].count).toBe(0);
		} finally {
			test.cleanup();
		}
	});

	it("does not create reset tokens or send email when PUBLIC_APP_URL disagrees with APP_ORIGIN", async () => {
		const test = createTestEnv({ email: true, publicAppUrl: "https://untrusted.example" });
		try {
			const user = await seedUser(test.db, { email: "untrusted-base@example.test" });
			const fetchMock = vi.fn(async () => new Response("{}", { status: 200 }));
			vi.stubGlobal("fetch", fetchMock);
			const response = await handlePlatformRequest(apiRequest("/api/forgot-password", {
				body: { email: user.email }
			}), test.env, test.ctx as never);
			expect(response.status).toBe(200);
			await flushContext(test.ctx);
			expect(fetchMock).not.toHaveBeenCalled();
			expect(test.db.query("SELECT COUNT(*) AS count FROM password_resets")[0].count).toBe(0);
		} finally {
			test.cleanup();
		}
	});

	it("builds invitation links only from the trusted configured origin", async () => {
		const test = createTestEnv({ email: true });
		try {
			const owner = await seedUser(test.db, { email: "owner@example.test" });
			const org = seedOrganization(test.db, { name: "Org" });
			seedMembership(test.db, org.id, owner.id, "owner");
			const session = await seedSession(test.db, { userId: owner.id, organizationId: org.id });
			const fetchMock = vi.fn(async () => new Response("{}", { status: 200 }));
			vi.stubGlobal("fetch", fetchMock);
			const response = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/invitations`, {
				session,
				body: { email: "invitee@example.test", role: "analyst" }
			}), test.env, test.ctx as never);
			expect(response.status).toBe(201);
			expect(fetchMock).toHaveBeenCalledTimes(1);
			const init = (fetchMock.mock.calls[0] as unknown[])[1] as RequestInit;
			const payload = JSON.parse(String(init.body));
			expect(payload.html).toContain('href="https://agentguard.test/accept-invitation#token=');
			expect(payload.html).not.toContain("/accept-invitation?token=");
		} finally {
			test.cleanup();
		}
	});

	it("refuses invitation creation when the trusted origin is not configured", async () => {
		const test = createTestEnv({ appOrigin: null, email: true });
		try {
			const owner = await seedUser(test.db, { email: "owner@example.test" });
			const org = seedOrganization(test.db, { name: "Org" });
			seedMembership(test.db, org.id, owner.id, "owner");
			const session = await seedSession(test.db, { userId: owner.id, organizationId: org.id });
			const fetchMock = vi.fn(async () => new Response("{}", { status: 200 }));
			vi.stubGlobal("fetch", fetchMock);
			const response = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/invitations`, {
				session,
				body: { email: "invitee@example.test", role: "analyst" }
			}), test.env, test.ctx as never);
			expect(response.status).toBe(403);
			expect(fetchMock).not.toHaveBeenCalled();
			expect(test.db.query("SELECT COUNT(*) AS count FROM invitations")[0].count).toBe(0);
		} finally {
			test.cleanup();
		}
	});

	it("refuses invitation creation when PUBLIC_APP_URL disagrees with APP_ORIGIN", async () => {
		const test = createTestEnv({ email: true, publicAppUrl: "https://untrusted.example" });
		try {
			const owner = await seedUser(test.db, { email: "owner@example.test" });
			const org = seedOrganization(test.db, { name: "Org" });
			seedMembership(test.db, org.id, owner.id, "owner");
			const session = await seedSession(test.db, { userId: owner.id, organizationId: org.id });
			const fetchMock = vi.fn(async () => new Response("{}", { status: 200 }));
			vi.stubGlobal("fetch", fetchMock);
			const response = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/invitations`, {
				session,
				body: { email: "invitee@example.test", role: "analyst" }
			}), test.env, test.ctx as never);
			expect(response.status).toBe(503);
			expect(fetchMock).not.toHaveBeenCalled();
			expect(test.db.query("SELECT COUNT(*) AS count FROM invitations")[0].count).toBe(0);
		} finally {
			test.cleanup();
		}
	});
});

describe("account enumeration resistance", () => {
	it("returns the same non-authenticated response for new and existing registration emails", async () => {
		const test = createTestEnv();
		try {
			const payload = {
				name: "New User",
				email: "new-user@example.test",
				password: DEFAULT_PASSWORD,
				organizationName: "New Org"
			};
			const first = await handlePlatformRequest(apiRequest("/api/register", { body: payload }), test.env, test.ctx as never);
			const second = await handlePlatformRequest(apiRequest("/api/register", { body: payload }), test.env, test.ctx as never);
			expect(first.status).toBe(202);
			expect(second.status).toBe(202);
			expect(await first.json()).toEqual(await second.json());
			expect(first.headers.get("set-cookie")).toBeNull();
			expect(second.headers.get("set-cookie")).toBeNull();
			expect(test.db.query("SELECT COUNT(*) AS count FROM users")[0].count).toBe(1);
		} finally {
			test.cleanup();
		}
	});

	it("returns the same invitation response for existing members and new addresses", async () => {
		const test = createTestEnv({ email: true });
		try {
			const owner = await seedUser(test.db, { email: "owner@example.test" });
			const member = await seedUser(test.db, { email: "member@example.test" });
			const org = seedOrganization(test.db, { name: "Org" });
			seedMembership(test.db, org.id, owner.id, "owner");
			seedMembership(test.db, org.id, member.id, "analyst");
			const session = await seedSession(test.db, { userId: owner.id, organizationId: org.id });
			const fetchMock = vi.fn(async () => new Response("{}", { status: 200 }));
			vi.stubGlobal("fetch", fetchMock);
			const existing = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/invitations`, {
				session,
				body: { email: member.email, role: "viewer" }
			}), test.env, test.ctx as never);
			expect(existing.status).toBe(201);
			expect(fetchMock).not.toHaveBeenCalled();
			const fresh = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/invitations`, {
				session,
				body: { email: "fresh@example.test", role: "viewer" }
			}), test.env, test.ctx as never);
			expect(fresh.status).toBe(201);
			expect(await existing.json()).toEqual(await fresh.json());
			expect(fetchMock).toHaveBeenCalledTimes(1);
			expect(test.db.query("SELECT COUNT(*) AS count FROM invitations")[0].count).toBe(1);
		} finally {
			test.cleanup();
		}
	});
});

describe("rate limiting and internal logging", () => {
	it("serializes concurrent bucket increments through the single UPSERT statement", async () => {
		const test = createTestEnv();
		try {
			const requests = Array.from({ length: 25 }, () => handlePlatformRequest(apiRequest("/api/register", {
				headers: { "cf-connecting-ip": "203.0.113.5" },
				body: {}
			}), test.env, test.ctx as never));
			const responses = await Promise.all(requests);
			const statuses = responses.map(response => response.status);
			expect(statuses.filter(status => status === 400)).toHaveLength(10);
			expect(statuses.filter(status => status === 429)).toHaveLength(15);
			expect(test.db.query("SELECT count FROM rate_limits")[0].count).toBe(25);
		} finally {
			test.cleanup();
		}
	});

	it("logs a sanitized internal error without credentials or request data", async () => {
		const test = createTestEnv();
		const errorSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
		try {
			vi.spyOn(test.db, "prepare").mockImplementation(() => {
				throw new Error("database failure with secret@example.test");
			});
			const email = "secret-user@example.test";
			const password = "very-secret-password-123";
			const response = await handlePlatformRequest(apiRequest("/api/login", {
				body: { email, password }
			}), test.env, test.ctx as never);
			expect(response.status).toBe(503);
			const logged = errorSpy.mock.calls.flat().join(" ");
			expect(logged).toContain("internal_error");
			expect(logged).not.toContain(email);
			expect(logged).not.toContain(password);
			expect(logged).not.toContain("secret-user");
			expect(logged).not.toContain("very-secret");
		} finally {
			test.cleanup();
		}
	});
});

describe("account export and deletion", () => {
	it("exports only the authenticated user's profile and own activity", async () => {
		const test = createTestEnv();
		try {
			const user = await seedUser(test.db, { email: "export@example.test" });
			const org = seedOrganization(test.db, { name: "Export Org" });
			seedMembership(test.db, org.id, user.id, "owner");
			test.db.execute(
				"INSERT INTO assessments (id, organization_id, created_by, outcome, severity, findings_json, rule_version, created_at) VALUES (?, ?, ?, 'no_configuration_risks_detected', 'low', '{}', '1.0', ?)",
				crypto.randomUUID(), org.id, user.id, Math.floor(Date.now() / 1000)
			);
			const session = await seedSession(test.db, { userId: user.id, organizationId: org.id });
			const response = await handlePlatformRequest(apiRequest("/api/account/export", { session }), test.env, test.ctx as never);
			expect(response.status).toBe(200);
			const body = await response.json() as Record<string, unknown>;
			expect((body.user as Record<string, unknown>).email).toBe(user.email);
			expect((body.memberships as unknown[]).length).toBe(1);
			expect((body.assessmentsCreated as unknown[]).length).toBe(1);
			expect(JSON.stringify(body)).not.toContain("password_hash");
			expect(JSON.stringify(body)).not.toContain("passwordHash");
			expect(JSON.stringify(body)).not.toContain(user.passwordHash);
			expect(JSON.stringify(body)).not.toContain("test-session-token");
		} finally {
			test.cleanup();
		}
	});

	it("blocks account deletion for owners and deletes non-owner accounts after confirmation", async () => {
		const test = createTestEnv();
		try {
			const owner = await seedUser(test.db, { email: "owner@example.test" });
			const member = await seedUser(test.db, { email: "member@example.test" });
			const org = seedOrganization(test.db, { name: "Account Org" });
			seedMembership(test.db, org.id, owner.id, "owner");
			seedMembership(test.db, org.id, member.id, "analyst");
			const now = Math.floor(Date.now() / 1000);
			test.db.execute(
				"INSERT INTO assessments (id, organization_id, created_by, outcome, severity, findings_json, rule_version, created_at) VALUES (?, ?, ?, 'no_configuration_risks_detected', 'low', '{}', '1.0', ?)",
				"member-assessment", org.id, member.id, now
			);
			test.db.execute(
				"INSERT INTO invitations (id, organization_id, email, role, invited_by, token_hash, created_at, expires_at) VALUES (?, ?, ?, 'viewer', ?, ?, ?, ?)",
				"member-invite", org.id, "invited@example.test", member.id, "invite-hash", now, now + 3600
			);
			test.db.execute(
				"INSERT INTO chat_conversations (id, organization_id, user_id, title, created_at, updated_at, expires_at) VALUES (?, ?, ?, 'Member chat', ?, ?, ?)",
				"member-chat", org.id, member.id, now, now, now + 3600
			);
			const memberSession = await seedSession(test.db, { userId: member.id, organizationId: org.id, token: "member-session" });
			const badConfirm = await handlePlatformRequest(apiRequest("/api/account", {
				method: "DELETE",
				session: memberSession,
				body: { password: DEFAULT_PASSWORD, confirm: "NO" }
			}), test.env, test.ctx as never);
			expect(badConfirm.status).toBe(400);
			const badPassword = await handlePlatformRequest(apiRequest("/api/account", {
				method: "DELETE",
				session: memberSession,
				body: { password: "wrong-password-123", confirm: "DELETE" }
			}), test.env, test.ctx as never);
			expect(badPassword.status).toBe(403);
			const deleted = await handlePlatformRequest(apiRequest("/api/account", {
				method: "DELETE",
				session: memberSession,
				body: { password: DEFAULT_PASSWORD, confirm: "DELETE" }
			}), test.env, test.ctx as never);
			expect(deleted.status).toBe(200);
			expect(deleted.headers.get("set-cookie")).toContain("Max-Age=0");
			expect(test.db.query("SELECT COUNT(*) AS count FROM users WHERE id = ?", member.id)[0].count).toBe(0);
			expect(test.db.query("SELECT COUNT(*) AS count FROM sessions WHERE user_id = ?", member.id)[0].count).toBe(0);
			expect(test.db.query("SELECT COUNT(*) AS count FROM organization_members WHERE user_id = ?", member.id)[0].count).toBe(0);
			expect(test.db.query("SELECT COUNT(*) AS count FROM chat_conversations WHERE id = 'member-chat'")[0].count).toBe(0);
			const preservedAssessment = test.db.query<{ created_by: string | null }>("SELECT created_by FROM assessments WHERE id = 'member-assessment'");
			expect(preservedAssessment).toHaveLength(1);
			expect(preservedAssessment[0].created_by).toBeNull();
			const preservedInvitation = test.db.query<{ invited_by: string | null }>("SELECT invited_by FROM invitations WHERE id = 'member-invite'");
			expect(preservedInvitation).toHaveLength(1);
			expect(preservedInvitation[0].invited_by).toBeNull();
			const audit = test.db.query("SELECT organization_id, actor_user_id, event_type FROM audit_logs WHERE event_type = 'account.deleted' AND organization_id = ?", org.id);
			expect(audit.length).toBe(1);
			expect(audit[0].actor_user_id).toBeNull();

			const ownerSession = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "owner-session" });
			const ownerDelete = await handlePlatformRequest(apiRequest("/api/account", {
				method: "DELETE",
				session: ownerSession,
				body: { password: DEFAULT_PASSWORD, confirm: "DELETE" }
			}), test.env, test.ctx as never);
			expect(ownerDelete.status).toBe(409);
			expect(test.db.query("SELECT COUNT(*) AS count FROM users WHERE id = ?", owner.id)[0].count).toBe(1);
		} finally {
			test.cleanup();
		}
	});
});

describe("organization ownership and invitation management", () => {
	it("transfers ownership only for the owner after password and confirmation checks", async () => {
		const test = createTestEnv();
		try {
			const owner = await seedUser(test.db, { email: "owner@example.test" });
			const target = await seedUser(test.db, { email: "target@example.test" });
			const admin = await seedUser(test.db, { email: "admin@example.test" });
			const org = seedOrganization(test.db, { name: "Transfer Org" });
			seedMembership(test.db, org.id, owner.id, "owner");
			seedMembership(test.db, org.id, target.id, "analyst");
			seedMembership(test.db, org.id, admin.id, "admin");
			const ownerSession = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "owner-session" });
			const adminSession = await seedSession(test.db, { userId: admin.id, organizationId: org.id, token: "admin-session" });
			const deniedAdmin = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/transfer-ownership`, {
				session: adminSession,
				body: { userId: target.id, password: DEFAULT_PASSWORD, confirm: "TRANSFER" }
			}), test.env, test.ctx as never);
			expect(deniedAdmin.status).toBe(403);
			const badConfirm = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/transfer-ownership`, {
				session: ownerSession,
				body: { userId: target.id, password: DEFAULT_PASSWORD, confirm: "NO" }
			}), test.env, test.ctx as never);
			expect(badConfirm.status).toBe(400);
			const badPassword = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/transfer-ownership`, {
				session: ownerSession,
				body: { userId: target.id, password: "wrong-password-123", confirm: "TRANSFER" }
			}), test.env, test.ctx as never);
			expect(badPassword.status).toBe(403);
			const transferred = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/transfer-ownership`, {
				session: ownerSession,
				body: { userId: target.id, password: DEFAULT_PASSWORD, confirm: "TRANSFER" }
			}), test.env, test.ctx as never);
			expect(transferred.status).toBe(200);
			const roles = test.db.query<{ user_id: string; role: string }>("SELECT user_id, role FROM organization_members WHERE organization_id = ?", org.id);
			expect(roles.find(row => row.user_id === owner.id)?.role).toBe("admin");
			expect(roles.find(row => row.user_id === target.id)?.role).toBe("owner");
			expect(roles.filter(row => row.role === "owner")).toHaveLength(1);
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'organization.ownership_transferred'", org.id)[0].count).toBe(1);
		} finally {
			test.cleanup();
		}
	});

	it("deletes an organization only for its owner with exact confirmation and password", async () => {
		const test = createTestEnv();
		try {
			const owner = await seedUser(test.db, { email: "owner@example.test" });
			const member = await seedUser(test.db, { email: "member@example.test" });
			const org = seedOrganization(test.db, { name: "Delete Me Org" });
			const otherOrg = seedOrganization(test.db, { name: "Other Org" });
			seedMembership(test.db, org.id, owner.id, "owner");
			seedMembership(test.db, org.id, member.id, "analyst");
			seedMembership(test.db, otherOrg.id, owner.id, "owner");
			const session = await seedSession(test.db, { userId: owner.id, organizationId: org.id });
			test.db.execute(
				"INSERT INTO assessments (id, organization_id, created_by, outcome, severity, findings_json, rule_version, created_at) VALUES (?, ?, ?, 'no_configuration_risks_detected', 'low', '{}', '1.0', ?)",
				"assessment-1", org.id, owner.id, Math.floor(Date.now() / 1000)
			);
			test.db.execute(
				"INSERT INTO invitations (id, organization_id, email, role, invited_by, token_hash, created_at, expires_at) VALUES (?, ?, ?, 'analyst', ?, ?, ?, ?)",
				"invite-1", org.id, "invite@example.test", owner.id, "token-hash", Math.floor(Date.now() / 1000), Math.floor(Date.now() / 1000) + 3600
			);
			test.db.execute(
				"INSERT INTO chat_conversations (id, organization_id, user_id, title, created_at, updated_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
				"conversation-1", org.id, member.id, "Chat", Math.floor(Date.now() / 1000), Math.floor(Date.now() / 1000), Math.floor(Date.now() / 1000) + 3600
			);
			test.db.execute(
				"INSERT INTO chat_messages (id, conversation_id, organization_id, user_id, role, content, created_at) VALUES (?, ?, ?, ?, 'user', 'Hello', ?)",
				"message-1", "conversation-1", org.id, member.id, Math.floor(Date.now() / 1000)
			);
			const wrongName = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}`, {
				method: "DELETE",
				session,
				body: { confirm: "Wrong", password: DEFAULT_PASSWORD }
			}), test.env, test.ctx as never);
			expect(wrongName.status).toBe(400);
			const wrongPassword = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}`, {
				method: "DELETE",
				session,
				body: { confirm: org.name, password: "wrong-password-123" }
			}), test.env, test.ctx as never);
			expect(wrongPassword.status).toBe(403);
			const deleted = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}`, {
				method: "DELETE",
				session,
				body: { confirm: org.name, password: DEFAULT_PASSWORD }
			}), test.env, test.ctx as never);
			expect(deleted.status).toBe(200);
			expect(test.db.query("SELECT COUNT(*) AS count FROM organizations WHERE id = ?", org.id)[0].count).toBe(0);
			expect(test.db.query("SELECT COUNT(*) AS count FROM organization_members WHERE organization_id = ?", org.id)[0].count).toBe(0);
			expect(test.db.query("SELECT COUNT(*) AS count FROM assessments WHERE organization_id = ?", org.id)[0].count).toBe(0);
			expect(test.db.query("SELECT COUNT(*) AS count FROM invitations WHERE organization_id = ?", org.id)[0].count).toBe(0);
			expect(test.db.query("SELECT COUNT(*) AS count FROM chat_messages WHERE organization_id = ?", org.id)[0].count).toBe(0);
			expect(test.db.query("SELECT COUNT(*) AS count FROM organizations WHERE id = ?", otherOrg.id)[0].count).toBe(1);
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'organization.deleted'", org.id)[0].count).toBe(1);
			expect(() => test.db.execute("DELETE FROM audit_logs WHERE organization_id = ?", org.id)).toThrow();
		} finally {
			test.cleanup();
		}
	});

	it("lists and revokes pending invitations with role restrictions and confirmation", async () => {
		const test = createTestEnv();
		try {
			const owner = await seedUser(test.db, { email: "owner@example.test" });
			const admin = await seedUser(test.db, { email: "admin@example.test" });
			const org = seedOrganization(test.db, { name: "Invite Org" });
			seedMembership(test.db, org.id, owner.id, "owner");
			seedMembership(test.db, org.id, admin.id, "admin");
			const ownerSession = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "owner-session" });
			const adminSession = await seedSession(test.db, { userId: admin.id, organizationId: org.id, token: "admin-session" });
			const now = Math.floor(Date.now() / 1000);
			test.db.execute(
				"INSERT INTO invitations (id, organization_id, email, role, invited_by, token_hash, created_at, expires_at) VALUES (?, ?, ?, 'admin', ?, ?, ?, ?)",
				"invite-admin", org.id, "admin-invite@example.test", owner.id, "hash-admin", now, now + 3600
			);
			test.db.execute(
				"INSERT INTO invitations (id, organization_id, email, role, invited_by, token_hash, created_at, expires_at) VALUES (?, ?, ?, 'analyst', ?, ?, ?, ?)",
				"invite-analyst", org.id, "analyst-invite@example.test", owner.id, "hash-analyst", now, now + 3600
			);
			const listed = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/invitations`, { session: ownerSession }), test.env, test.ctx as never);
			expect(listed.status).toBe(200);
			const body = await listed.json() as { invitations: Array<Record<string, unknown>> };
			expect(body.invitations).toHaveLength(2);
			expect(JSON.stringify(body)).not.toContain("hash-admin");
			expect(JSON.stringify(body)).not.toContain("token_hash");
			const missingConfirm = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/invitations/invite-admin`, {
				method: "DELETE",
				session: adminSession,
				body: {}
			}), test.env, test.ctx as never);
			expect(missingConfirm.status).toBe(400);
			const adminDenied = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/invitations/invite-admin`, {
				method: "DELETE",
				session: adminSession,
				body: { confirm: true }
			}), test.env, test.ctx as never);
			expect(adminDenied.status).toBe(403);
			const adminRevokesAnalyst = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/invitations/invite-analyst`, {
				method: "DELETE",
				session: adminSession,
				body: { confirm: true }
			}), test.env, test.ctx as never);
			expect(adminRevokesAnalyst.status).toBe(200);
			const ownerRevokesAdmin = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/invitations/invite-admin`, {
				method: "DELETE",
				session: ownerSession,
				body: { confirm: true }
			}), test.env, test.ctx as never);
			expect(ownerRevokesAdmin.status).toBe(200);
			expect(test.db.query("SELECT COUNT(*) AS count FROM invitations WHERE organization_id = ?", org.id)[0].count).toBe(0);
		} finally {
			test.cleanup();
		}
	});
});

function eventOrigin(appOrigin: string | null): string {
	if (appOrigin === "http://agentguard.test") return appOrigin;
	return "https://agentguard.test";
}
