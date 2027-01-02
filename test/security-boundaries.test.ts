import { describe, expect, it, vi } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { computeAuditArchiveHmac, verifyAuditArchiveHmac } from "../src/audit-archive";
import { TEST_AUDIT_ARCHIVE_HMAC_KEY, APP_ORIGIN, DEFAULT_PASSWORD, apiRequest, createTestEnv, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

async function setup() {
	const test = createTestEnv();
	const owner = await seedUser(test.db, { email: "boundary-owner@example.test" });
	const admin = await seedUser(test.db, { email: "boundary-admin@example.test" });
	const analyst = await seedUser(test.db, { email: "boundary-analyst@example.test" });
	const viewer = await seedUser(test.db, { email: "boundary-viewer@example.test" });
	const otherOwner = await seedUser(test.db, { email: "boundary-other@example.test" });
	const org = seedOrganization(test.db, { name: "Boundary Org" });
	const otherOrg = seedOrganization(test.db, { name: "Other Boundary Org" });
	seedMembership(test.db, org.id, owner.id, "owner");
	seedMembership(test.db, org.id, admin.id, "admin");
	seedMembership(test.db, org.id, analyst.id, "analyst");
	seedMembership(test.db, org.id, viewer.id, "viewer");
	seedMembership(test.db, otherOrg.id, otherOwner.id, "owner");
	const ownerSession = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "boundary-owner-session" });
	const adminSession = await seedSession(test.db, { userId: admin.id, organizationId: org.id, token: "boundary-admin-session" });
	const analystSession = await seedSession(test.db, { userId: analyst.id, organizationId: org.id, token: "boundary-analyst-session" });
	const viewerSession = await seedSession(test.db, { userId: viewer.id, organizationId: org.id, token: "boundary-viewer-session" });
	const otherSession = await seedSession(test.db, { userId: otherOwner.id, organizationId: otherOrg.id, token: "boundary-other-session" });
	return { test, owner, admin, analyst, viewer, otherOwner, org, otherOrg, ownerSession, adminSession, analystSession, viewerSession, otherSession };
}

function rawRequest(path: string, options: {
	method?: string;
	token?: string;
	csrf?: string | null;
	origin?: string | null;
	body?: unknown;
	extraHeaders?: Record<string, string>;
} = {}) {
	const method = options.method ?? "POST";
	const headers = new Headers(options.extraHeaders);
	if (options.origin !== null) headers.set("Origin", options.origin ?? APP_ORIGIN);
	if (options.token) headers.set("Cookie", `__Host-agentguard_session=${options.token}`);
	if (options.csrf) headers.set("X-CSRF-Token", options.csrf);
	let body: string | undefined;
	if (options.body !== undefined) {
		headers.set("Content-Type", "application/json");
		body = JSON.stringify(options.body);
	}
	return new Request(`${APP_ORIGIN}${path}`, { method, headers, body });
}

describe("CSRF, origin validation, and rate limits", () => {
	it("enforces origin and CSRF on cookie-authenticated mutations and allows safe reads", async () => {
		const { test, org, ownerSession } = await setup();
		try {
			const path = `/api/orgs/${org.id}/api-keys`;
			const body = { name: "Boundary key", scopes: ["org:read"], expiresInDays: 7 };
			const valid = await handlePlatformRequest(rawRequest(path, { token: ownerSession.token, csrf: ownerSession.csrf, body }), test.env, test.ctx as never);
			expect(valid.status).toBe(201);

			for (const request of [
				rawRequest(path, { token: ownerSession.token, csrf: null, body }),
				rawRequest(path, { token: ownerSession.token, csrf: "wrong-csrf-token", body }),
				rawRequest(path, { token: ownerSession.token, csrf: ownerSession.csrf, origin: "https://evil.example", body }),
				rawRequest(path, { token: ownerSession.token, csrf: ownerSession.csrf, origin: null, body })
			]) {
				const response = await handlePlatformRequest(request, test.env, test.ctx as never);
				expect(response.status).toBe(403);
			}
			// Safe GET requests do not require origin or CSRF.
			const read = await handlePlatformRequest(rawRequest(`/api/orgs/${org.id}`, { method: "GET", token: ownerSession.token, origin: null }), test.env, test.ctx as never);
			expect(read.status).toBe(200);

		} finally {
			test.cleanup();
		}
	});

	it("requires a valid origin for unauthenticated login and CSRF for logout", async () => {
		const { test, owner, org, ownerSession } = await setup();
		try {
			const loginBody = { email: owner.email, password: DEFAULT_PASSWORD };
			expect((await handlePlatformRequest(apiRequest("/api/login", { body: loginBody, origin: "https://evil.example" }), test.env, test.ctx as never)).status).toBe(403);
			expect((await handlePlatformRequest(rawRequest("/api/login", { body: loginBody, origin: null }), test.env, test.ctx as never)).status).toBe(403);
			const login = await handlePlatformRequest(apiRequest("/api/login", { body: loginBody }), test.env, test.ctx as never);
			expect(login.status).toBe(200);

			const logoutSession = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "logout-session", csrf: "logout-csrf" });
			expect((await handlePlatformRequest(rawRequest("/api/logout", { token: logoutSession.token, csrf: null }), test.env, test.ctx as never)).status).toBe(403);
			expect((await handlePlatformRequest(rawRequest("/api/logout", { token: logoutSession.token, csrf: logoutSession.csrf, origin: "https://evil.example" }), test.env, test.ctx as never)).status).toBe(403);
			expect((await handlePlatformRequest(apiRequest("/api/logout", { method: "POST", session: ownerSession }), test.env, test.ctx as never)).status).toBe(200);
			expect((await handlePlatformRequest(apiRequest("/api/session", { headers: { Cookie: `__Host-agentguard_session=${logoutSession.token}` } }), test.env, test.ctx as never)).status).toBe(200);
		} finally {
			test.cleanup();
		}
	});

	it("allows machine bearer credentials without browser Origin while keeping cookie CSRF required", async () => {
		const { test, org, ownerSession } = await setup();
		try {
			const created = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/api-keys`, {
				session: ownerSession,
				body: { name: "Assess key", scopes: ["assess:create"], expiresInDays: 7 }
			}), test.env, test.ctx as never);
			expect(created.status).toBe(201);
			const token = (await created.json() as { token: string }).token;
			const request = rawRequest(`/api/orgs/${org.id}/assessments`, {
				method: "POST",
				origin: "https://evil.example",
				body: { config: { agent: { authentication: { required: true } } } },
				extraHeaders: { Authorization: `Bearer ${token}` }
			});
			const response = await handlePlatformRequest(request, test.env, test.ctx as never);
			expect(response.status).not.toBe(403);
			expect([201, 200]).toContain(response.status);
			// An API key cannot bypass step-up or manage other credentials.
			const manage = rawRequest(`/api/orgs/${org.id}/api-keys`, {
				method: "POST",
				origin: "https://evil.example",
				body: { name: "Denied", scopes: ["org:read"] },
				extraHeaders: { Authorization: `Bearer ${token}` }
			});
			expect((await handlePlatformRequest(manage, test.env, test.ctx as never)).status).toBe(403);
		} finally {
			test.cleanup();
		}
	});

	it("rate limits repeated asset registration and stores only hashed bucket identifiers", async () => {
		const { test, org, owner } = await setup();
		try {
			const session = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "rate-session", csrf: "rate-csrf" });
			for (let index = 0; index < 20; index++) {
				const response = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/assets`, {
					session,
					body: { name: `Rate asset ${index}` }
				}), test.env, test.ctx as never);
				expect(response.status).toBe(201);
			}
			const limited = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/assets`, {
				session,
				body: { name: "Rate asset limited" }
			}), test.env, test.ctx as never);
			expect(limited.status).toBe(429);
			const rows = test.db.query<{ key_hash: string; count: number }>("SELECT key_hash, count FROM rate_limits WHERE count >= 20");
			expect(rows.length).toBeGreaterThanOrEqual(1);
			expect(rows.every(row => /^[A-Za-z0-9_-]{43}$/.test(row.key_hash) && !row.key_hash.includes(owner.id))).toBe(true);
		} finally {
			test.cleanup();
		}
	});
});

describe("cross-organization access boundaries", () => {
	it("returns not found for cross-tenant organizations and resources across enterprise APIs", async () => {
		const { test, org, otherOrg, ownerSession, otherSession } = await setup();
		try {
			const otherKey = await handlePlatformRequest(apiRequest(`/api/orgs/${otherOrg.id}/api-keys`, {
				session: otherSession,
				body: { name: "Other key", scopes: ["org:read"], expiresInDays: 7 }
			}), test.env, test.ctx as never);
			expect(otherKey.status).toBe(201);
			const otherKeyId = (await otherKey.json() as { apiKey: { id: string } }).apiKey.id;

			const requests: Array<[string, string, unknown?]> = [
				["GET", `/api/orgs/${otherOrg.id}`],
				["GET", `/api/orgs/${otherOrg.id}/members`],
				["GET", `/api/orgs/${otherOrg.id}/api-keys`],
				["GET", `/api/orgs/${otherOrg.id}/audit-logs`],
				["GET", `/api/orgs/${otherOrg.id}/audit-logs/archives`],
				["GET", `/api/orgs/${otherOrg.id}/scim-tokens`],
				["GET", `/api/orgs/${otherOrg.id}/sso`],
				["GET", `/api/orgs/${otherOrg.id}/siem`],
				["GET", `/api/orgs/${otherOrg.id}/security/status`],
				["GET", `/api/orgs/${otherOrg.id}/security/outbox`],
				["GET", `/api/orgs/${otherOrg.id}/governance`],
				["GET", `/api/orgs/${otherOrg.id}/monitoring/status`],
				["GET", `/api/orgs/${otherOrg.id}/monitoring/assets`],
				["GET", `/api/orgs/${otherOrg.id}/monitoring/incidents`],
				["POST", `/api/orgs/${otherOrg.id}/api-keys`, { name: "Cross", scopes: ["org:read"] }],
				["POST", `/api/orgs/${otherOrg.id}/monitoring/assets`, { name: "Cross asset" }],
				["POST", `/api/orgs/${otherOrg.id}/transfer-ownership`, { userId: "someone", confirm: "TRANSFER", password: DEFAULT_PASSWORD }]
			];
			for (const [method, path, body] of requests) {
				const response = await handlePlatformRequest(apiRequest(path, { method, session: ownerSession, body }), test.env, test.ctx as never);
				expect(response.status, `${method} ${path}`).toBe(404);
			}
			// Resource IDs from another tenant are not found through this tenant's path.
			const crossRotate = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/api-keys/${otherKeyId}/rotate`, {
				session: ownerSession,
				body: {}
			}), test.env, test.ctx as never);
			expect(crossRotate.status).toBe(404);
			const crossRevoke = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/api-keys/${otherKeyId}`, {
				method: "DELETE",
				session: ownerSession,
				body: { confirm: true }
			}), test.env, test.ctx as never);
			expect(crossRevoke.status).toBe(404);
			expect(test.db.query<{ revoked_at: number | null }>("SELECT revoked_at FROM api_keys WHERE id = ?", otherKeyId)[0].revoked_at).toBeNull();
			// The other tenant still has its own working data.
			const own = await handlePlatformRequest(apiRequest(`/api/orgs/${otherOrg.id}/api-keys`, { session: otherSession }), test.env, test.ctx as never);
			expect(own.status).toBe(200);
			expect((await own.json() as { apiKeys: unknown[] }).apiKeys).toHaveLength(1);
		} finally {
			test.cleanup();
		}
	});
});

describe("ownership transfer concurrency", () => {
	it("allows exactly one of two concurrent ownership transfers and leaves one valid owner", async () => {
		const test = createTestEnv();
		const errorSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
		try {
			const owner = await seedUser(test.db, { email: "transfer-owner@example.test" });
			const admin = await seedUser(test.db, { email: "transfer-admin@example.test" });
			const outsider = await seedUser(test.db, { email: "transfer-outsider@example.test" });
			const org = seedOrganization(test.db, { name: "Transfer Org" });
			seedMembership(test.db, org.id, owner.id, "owner");
			seedMembership(test.db, org.id, admin.id, "admin");
			const ownerSessionOne = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "transfer-owner-one", csrf: "transfer-csrf-one" });
			const ownerSessionTwo = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "transfer-owner-two", csrf: "transfer-csrf-two" });
			const adminSession = await seedSession(test.db, { userId: admin.id, organizationId: org.id, token: "transfer-admin-session" });
			const path = `/api/orgs/${org.id}/transfer-ownership`;
			const post = (session: { token: string; csrf: string }, body: Record<string, unknown>) => handlePlatformRequest(apiRequest(path, { session, body }), test.env, test.ctx as never);

			expect((await post(adminSession, { userId: owner.id, confirm: "TRANSFER", password: DEFAULT_PASSWORD })).status).toBe(403);
			expect((await post(ownerSessionOne, { userId: admin.id, confirm: "WRONG", password: DEFAULT_PASSWORD })).status).toBe(400);
			expect((await post(ownerSessionOne, { userId: admin.id, confirm: "TRANSFER", password: "wrong-password" })).status).toBe(403);

			const [first, second] = await Promise.all([
				post(ownerSessionOne, { userId: admin.id, confirm: "TRANSFER", password: DEFAULT_PASSWORD }),
				post(ownerSessionTwo, { userId: admin.id, confirm: "TRANSFER", password: DEFAULT_PASSWORD })
			]);
			expect([first.status, second.status].sort()).toEqual([200, 409]);
			const ownerRows = test.db.query<{ user_id: string }>("SELECT user_id FROM organization_members WHERE organization_id = ? AND role = 'owner'", org.id);
			expect(ownerRows).toEqual([{ user_id: admin.id }]);
			expect(test.db.query<{ role: string }>("SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?", org.id, owner.id)[0].role).toBe("admin");
			expect(test.db.query("SELECT COUNT(*) AS count FROM organization_transfer_guards")[0].count).toBe(0);
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'organization.ownership_transferred'", org.id)[0].count).toBe(1);
			expect((await post(ownerSessionOne, { userId: admin.id, confirm: "TRANSFER", password: DEFAULT_PASSWORD })).status).toBe(403);
			expect(outsider.id).toBeTruthy();
		} finally {
			errorSpy.mockRestore();
			test.cleanup();
		}
	});
});

describe("audit archive HMAC verification", () => {
	it("verifies archive HMAC signatures and rejects missing, wrong, or tampered signatures", async () => {
		const test = createTestEnv({ auditArchiveAfterDays: "1" });
		const errorSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
		try {
			const owner = await seedUser(test.db, { email: "archive-hmac@example.test" });
			const org = seedOrganization(test.db, { name: "Archive HMAC Org" });
			seedMembership(test.db, org.id, owner.id, "owner");
			const session = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "archive-hmac-session" });
			const now = Math.floor(Date.now() / 1000);
			const old = now - 5 * 86400;
			test.db.execute(
				"INSERT INTO audit_logs (id, organization_id, actor_user_id, event_type, metadata_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
				"hmac-old-1", org.id, owner.id, "auth.login", '{"note":"archive me"}', old
			);
			const created = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/archives`, {
				session,
				body: { confirm: true }
			}), test.env, test.ctx as never);
			expect(created.status).toBe(201);
			const archive = await created.json() as { id: string; organization_id: string; period_start: number; period_end: number; digest_sha256: string; hmac_sha256: string };
			expect(archive.hmac_sha256).toMatch(/^[A-Za-z0-9_-]{43}$/);
			const detail = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/archives/${archive.id}`, { session }), test.env, test.ctx as never);
			expect(detail.status).toBe(200);
			const detailBody = await detail.json() as { verified: boolean; entries: unknown[] };
			expect(detailBody.verified).toBe(true);

			const signatureInput = {
				organizationId: archive.organization_id,
				periodStart: archive.period_start,
				periodEnd: archive.period_end,
				entries: detailBody.entries as never,
				digest: archive.digest_sha256
			};
			const expected = await computeAuditArchiveHmac(signatureInput, TEST_AUDIT_ARCHIVE_HMAC_KEY);
			expect(expected).toBe(archive.hmac_sha256);
			expect(await verifyAuditArchiveHmac(signatureInput, TEST_AUDIT_ARCHIVE_HMAC_KEY, archive.hmac_sha256)).toBe(true);
			const tamperedSignature = archive.hmac_sha256.slice(0, -1) + (archive.hmac_sha256.endsWith("A") ? "B" : "A");
			expect(tamperedSignature).not.toBe(archive.hmac_sha256);
			expect(await verifyAuditArchiveHmac(signatureInput, TEST_AUDIT_ARCHIVE_HMAC_KEY, tamperedSignature)).toBe(false);
			expect(await verifyAuditArchiveHmac(signatureInput, "different-test-key-with-enough-length-123456", archive.hmac_sha256)).toBe(false);
			expect(await verifyAuditArchiveHmac({ ...signatureInput, digest: "tampered-digest" }, TEST_AUDIT_ARCHIVE_HMAC_KEY, archive.hmac_sha256)).toBe(false);
			expect(await verifyAuditArchiveHmac(signatureInput, TEST_AUDIT_ARCHIVE_HMAC_KEY, null)).toBe(false);

			// A forged row with a non-null but invalid HMAC is rejected without leaking entries.
			test.db.execute(
				"INSERT INTO audit_archives (id, organization_id, period_start, period_end, event_count, digest_sha256, hmac_sha256, entries_json, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
				"forged-hmac-archive", org.id, now + 1000, now + 2000, 1, "forged-digest", "forged-hmac-value", JSON.stringify([{ id: "secret-entry", actor_user_id: null, event_type: "secret.event", metadata_json: "{\"secret\":\"do-not-return\"}", created_at: old }]), owner.id, now
			);
			const forged = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/archives/forged-hmac-archive`, { session }), test.env, test.ctx as never);
			expect(forged.status).toBe(409);
			const forgedText = await forged.text();
			expect(forgedText).not.toContain("secret-entry");
			expect(forgedText).not.toContain("do-not-return");
			expect(errorSpy.mock.calls.flat().join(" ")).toContain("audit_archive_integrity");

			// Without a configured HMAC key, archive creation and reads fail closed.
			test.env.AUDIT_ARCHIVE_HMAC_KEY = undefined;
			expect((await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/archives/${archive.id}`, { session }), test.env, test.ctx as never)).status).toBe(503);
			expect((await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/archives`, { session, body: { confirm: true } }), test.env, test.ctx as never)).status).toBe(503);
		} finally {
			errorSpy.mockRestore();
			test.cleanup();
		}
	});
});
