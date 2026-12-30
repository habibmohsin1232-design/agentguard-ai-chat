import { describe, expect, it } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { sha256 } from "../src/security";
import { apiRequest, createTestEnv, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

async function setup() {
	const test = createTestEnv();
	const owner = await seedUser(test.db, { email: "access-owner@example.test" });
	const admin = await seedUser(test.db, { email: "access-admin@example.test" });
	const analyst = await seedUser(test.db, { email: "access-analyst@example.test" });
	const viewer = await seedUser(test.db, { email: "access-viewer@example.test" });
	const otherOwner = await seedUser(test.db, { email: "access-other@example.test" });
	const org = seedOrganization(test.db, { name: "Access Org" });
	const otherOrg = seedOrganization(test.db, { name: "Other Access Org" });
	seedMembership(test.db, org.id, owner.id, "owner");
	seedMembership(test.db, org.id, admin.id, "admin");
	seedMembership(test.db, org.id, analyst.id, "analyst");
	seedMembership(test.db, org.id, viewer.id, "viewer");
	seedMembership(test.db, otherOrg.id, otherOwner.id, "owner");
	const ownerSession = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "access-owner-session" });
	const analystSession = await seedSession(test.db, { userId: analyst.id, organizationId: org.id, token: "access-analyst-session" });
	const viewerSession = await seedSession(test.db, { userId: viewer.id, organizationId: org.id, token: "access-viewer-session" });
	const otherSession = await seedSession(test.db, { userId: otherOwner.id, organizationId: otherOrg.id, token: "access-other-session" });
	return { test, owner, admin, analyst, viewer, otherOwner, org, otherOrg, ownerSession, analystSession, viewerSession, otherSession };
}

describe("API key management and scopes", () => {
	it("creates hashed scoped keys, enforces scopes/expiry, rotates and revokes them, and isolates tenants", async () => {
		const { test, org, otherOrg, ownerSession, analystSession, viewerSession, otherSession } = await setup();
		try {
			const call = (session: { token: string; csrf: string }, path: string, body?: unknown, method?: string) =>
				handlePlatformRequest(apiRequest(path, { session, method, body }), test.env, test.ctx as never);
			const keyCall = (token: string, path: string, method = "GET", body?: unknown) =>
				handlePlatformRequest(apiRequest(path, { method, body, headers: { Authorization: `Bearer ${token}` }, origin: false }), test.env, test.ctx as never);

			expect((await call(analystSession, `/api/orgs/${org.id}/api-keys`, { name: "Denied", scopes: ["org:read"] })).status).toBe(403);
			expect((await call(viewerSession, `/api/orgs/${org.id}/api-keys`)).status).toBe(403);
			expect((await call(ownerSession, `/api/orgs/${org.id}/api-keys`, { name: "Invalid", scopes: [] })).status).toBe(400);
			expect((await call(ownerSession, `/api/orgs/${org.id}/api-keys`, { name: "Invalid", scopes: ["org:manage"] })).status).toBe(400);
			expect((await call(ownerSession, `/api/orgs/${org.id}/api-keys`, { name: "Invalid", scopes: ["org:read"], expiresInDays: 0 })).status).toBe(400);
			expect((await call(ownerSession, `/api/orgs/${org.id}/api-keys`, { name: "Invalid", scopes: ["org:read"], expiresInDays: 731 })).status).toBe(400);
			expect((await call(ownerSession, `/api/orgs/${org.id}/api-keys`, { name: "", scopes: ["org:read"] })).status).toBe(400);

			const created = await call(ownerSession, `/api/orgs/${org.id}/api-keys`, { name: "Read key", scopes: ["org:read"], expiresInDays: 30 });
			expect(created.status).toBe(201);
			const createdBody = await created.json() as { apiKey: { id: string; key_prefix: string; status: string; scopes: string[] }; token: string };
			expect(createdBody.token).toMatch(/^agk_/);
			expect(createdBody.apiKey.status).toBe("active");
			expect(createdBody.apiKey.scopes).toEqual(["org:read"]);
			expect(JSON.stringify(createdBody.apiKey)).not.toContain(createdBody.token);
			const stored = test.db.query<Record<string, unknown>>("SELECT * FROM api_keys WHERE id = ?", createdBody.apiKey.id)[0];
			expect(JSON.stringify(stored)).not.toContain(createdBody.token);
			expect(stored.token_hash).toBe(await sha256(createdBody.token));

			const listed = await call(ownerSession, `/api/orgs/${org.id}/api-keys`);
			expect(listed.status).toBe(200);
			const listedBody = await listed.json() as { apiKeys: Array<Record<string, unknown>>; availableScopes: string[] };
			expect(listedBody.availableScopes).toContain("assess:create");
			expect(listedBody.apiKeys).toHaveLength(1);
			expect(JSON.stringify(listedBody)).not.toContain(createdBody.token);
			expect(JSON.stringify(listedBody)).not.toContain("token_hash");
			expect((await call(otherSession, `/api/orgs/${otherOrg.id}/api-keys`).then(r => r.json()) as { apiKeys: unknown[] }).apiKeys).toHaveLength(0);

			// Scoped API key access and cross-tenant denial.
			expect((await keyCall(createdBody.token, `/api/orgs/${org.id}`)).status).toBe(200);
			expect((await keyCall(createdBody.token, `/api/orgs/${otherOrg.id}`)).status).toBe(404);
			expect((await keyCall(createdBody.token, `/api/orgs/${org.id}/audit-logs`)).status).toBe(403);
			expect((await keyCall(createdBody.token, `/api/orgs/${org.id}/api-keys`, "POST", { name: "No", scopes: ["org:read"] })).status).toBe(403);
			expect((await keyCall("agk_fake_prefix_aaaaaaaaaaaaaaaaaaaaaaaa", `/api/orgs/${org.id}`)).status).toBe(401);
			const assessKey = await call(ownerSession, `/api/orgs/${org.id}/api-keys`, { name: "Assess key", scopes: ["assess:read", "assess:create"] });
			const assessToken = (await assessKey.json() as { token: string }).token;
			expect((await keyCall(assessToken, `/api/orgs/${org.id}/assessments`)).status).toBe(200);
			expect((await keyCall(assessToken, `/api/orgs/${org.id}/api-keys`)).status).toBe(403);
			expect((await keyCall(assessToken, `/api/account/mfa`)).status).toBe(401);

			// Rotation invalidates the old token immediately.
			const rotate = await call(ownerSession, `/api/orgs/${org.id}/api-keys/${createdBody.apiKey.id}/rotate`, { expiresInDays: 60 });
			expect(rotate.status).toBe(200);
			const rotated = await rotate.json() as { token: string; apiKey: { id: string; status: string } };
			expect(rotated.token).not.toBe(createdBody.token);
			expect(rotated.apiKey.status).toBe("active");
			expect((await keyCall(createdBody.token, `/api/orgs/${org.id}`)).status).toBe(401);
			expect((await keyCall(rotated.token, `/api/orgs/${org.id}`)).status).toBe(200);
			expect((await call(otherSession, `/api/orgs/${otherOrg.id}/api-keys/${createdBody.apiKey.id}/rotate`, {})).status).toBe(404);

			// Expired keys are rejected and show as expired.
			test.db.execute("UPDATE api_keys SET expires_at = ? WHERE id = ?", Math.floor(Date.now() / 1000) - 10, createdBody.apiKey.id);
			expect((await keyCall(rotated.token, `/api/orgs/${org.id}`)).status).toBe(401);
			const listExpired = await call(ownerSession, `/api/orgs/${org.id}/api-keys`);
			const expiredKey = (await listExpired.json() as { apiKeys: Array<{ id: string; status: string }> }).apiKeys.find(item => item.id === createdBody.apiKey.id);
			expect(expiredKey?.status).toBe("expired");
			// Expired keys can still be rotated back into a valid state.
			expect((await call(ownerSession, `/api/orgs/${org.id}/api-keys/${createdBody.apiKey.id}/rotate`, { expiresInDays: 30 })).status).toBe(200);

			// Revocation requires confirmation and is permanent.
			expect((await call(ownerSession, `/api/orgs/${org.id}/api-keys/${createdBody.apiKey.id}`, {}, "DELETE")).status).toBe(400);
			expect((await call(otherSession, `/api/orgs/${otherOrg.id}/api-keys/${createdBody.apiKey.id}`, { confirm: true }, "DELETE")).status).toBe(404);
			expect((await call(ownerSession, `/api/orgs/${org.id}/api-keys/${createdBody.apiKey.id}`, { confirm: true }, "DELETE")).status).toBe(200);
			expect((await call(ownerSession, `/api/orgs/${org.id}/api-keys/${createdBody.apiKey.id}`, { confirm: true }, "DELETE")).status).toBe(404);
			expect((await call(ownerSession, `/api/orgs/${org.id}/api-keys/${createdBody.apiKey.id}/rotate`, {})).status).toBe(409);
			expect((await call(ownerSession, `/api/orgs/${org.id}/api-keys/missing-key/rotate`, {})).status).toBe(404);
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'api_key.revoked'", org.id)[0].count).toBe(1);
		} finally {
			test.cleanup();
		}
	});
});

describe("SCIM provisioning and authorization", () => {
	it("authenticates scoped SCIM tokens, provisions and updates users, protects owners, and isolates tenants", async () => {
		const { test, org, otherOrg, owner, ownerSession, analystSession, otherSession } = await setup();
		try {
			const call = (session: { token: string; csrf: string }, path: string, body?: unknown, method?: string) =>
				handlePlatformRequest(apiRequest(path, { session, method, body }), test.env, test.ctx as never);
			const scim = (token: string, path: string, body?: unknown, method?: string) =>
				handlePlatformRequest(apiRequest(path, {
					method,
					body,
					headers: token ? { Authorization: `Bearer ${token}` } : {},
					origin: false
				}), test.env, test.ctx as never);

			expect((await call(analystSession, `/api/orgs/${org.id}/scim-tokens`, { name: "Denied" })).status).toBe(403);
			expect((await call(ownerSession, `/api/orgs/${org.id}/scim-tokens`, { name: "Invalid", role: "owner" })).status).toBe(400);
			expect((await call(ownerSession, `/api/orgs/${org.id}/scim-tokens`, { name: "", role: "viewer" })).status).toBe(400);
			const createdToken = await call(ownerSession, `/api/orgs/${org.id}/scim-tokens`, { name: "IdP Provisioning", role: "analyst" });
			expect(createdToken.status).toBe(201);
			const createdTokenBody = await createdToken.json() as { token: { id: string; token_prefix: string; role: string }; value: string };
			expect(createdTokenBody.value).toMatch(/^ags_/);
			expect(createdTokenBody.token.role).toBe("analyst");
			const storedToken = test.db.query<Record<string, unknown>>("SELECT * FROM scim_tokens WHERE id = ?", createdTokenBody.token.id)[0];
			expect(JSON.stringify(storedToken)).not.toContain(createdTokenBody.value);
			expect(storedToken.token_hash).toBe(await sha256(createdTokenBody.value));
			const listed = await call(ownerSession, `/api/orgs/${org.id}/scim-tokens`);
			expect(listed.status).toBe(200);
			expect(JSON.stringify(await listed.json())).not.toContain(createdTokenBody.value);

			const otherTokenResponse = await call(otherSession, `/api/orgs/${otherOrg.id}/scim-tokens`, { name: "Other SCIM", role: "viewer" });
			const otherToken = (await otherTokenResponse.json() as { value: string }).value;
			const scimToken = createdTokenBody.value;
			const base = `/scim/v2/${org.id}`;

			// Authentication, tenant binding, and metadata.
			expect((await scim("", `${base}/Users`)).status).toBe(401);
			expect((await scim("ags_fake_prefix_aaaaaaaaaaaaaaaaaaaaaaaa", `${base}/Users`)).status).toBe(401);
			expect((await scim(scimToken, `/scim/v2/${otherOrg.id}/Users`)).status).toBe(401);
			const metadata = await scim(scimToken, `${base}/ServiceProviderConfig`);
			expect(metadata.status).toBe(200);
			expect(metadata.headers.get("content-type")).toContain("application/scim+json");
			expect(await metadata.json()).toMatchObject({ patch: { supported: true }, filter: { supported: true } });
			expect((await scim(scimToken, `${base}/Groups`)).status).toBe(200);

			// Provisioning creates a user, membership with the token role, and an identity link.
			const provisioned = await scim(scimToken, `${base}/Users`, {
				userName: "Provisioned.User@Example.test",
				externalId: "ext-001",
				displayName: "Provisioned User",
				active: true
			}, "POST");
			expect(provisioned.status).toBe(201);
			const expectedLocation = provisioned.headers.get("location");
			const resource = await provisioned.json() as { id: string; userName: string; active: boolean; externalId: string; roles: Array<{ value: string }> };
			expect(resource.userName).toBe("provisioned.user@example.test");
			expect(resource.active).toBe(true);
			expect(resource.externalId).toBe("ext-001");
			expect(resource.roles[0].value).toBe("analyst");
			expect(expectedLocation).toContain(`${base}/Users/`);
			const membership = test.db.query<{ role: string }>("SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?", org.id, resource.id)[0];
			expect(membership.role).toBe("analyst");
			expect(test.db.query("SELECT COUNT(*) AS count FROM scim_identities WHERE organization_id = ? AND user_id = ?", org.id, resource.id)[0].count).toBe(1);
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'scim.user_created'", org.id)[0].count).toBe(1);

			// Uniqueness and validation.
			expect((await scim(scimToken, `${base}/Users`, { userName: "provisioned.user@example.test" }, "POST")).status).toBe(409);
			expect((await scim(scimToken, `${base}/Users`, { userName: "other-email@example.test", externalId: "ext-001" }, "POST")).status).toBe(409);
			expect((await scim(scimToken, `${base}/Users`, { userName: "not-an-email" }, "POST")).status).toBe(400);
			expect((await scim(scimToken, `${base}/Users`, { userName: "bad-external@example.test", externalId: "" }, "POST")).status).toBe(400);

			// Listing, filtering, and pagination.
			const filtered = await scim(scimToken, `${base}/Users?filter=${encodeURIComponent('userName eq "provisioned.user@example.test"')}`);
			expect(filtered.status).toBe(200);
			const filteredBody = await filtered.json() as { totalResults: number; Resources: Array<{ id: string }> };
			expect(filteredBody.totalResults).toBe(1);
			expect(filteredBody.Resources[0].id).toBe(resource.id);
			expect((await scim(scimToken, `${base}/Users?filter=${encodeURIComponent('emails co "example"')}`)).status).toBe(400);
			const paged = await scim(scimToken, `${base}/Users?startIndex=1&count=1`);
			expect(await paged.json()).toMatchObject({ totalResults: 1, itemsPerPage: 1 });

			// Tenant isolation for direct resource access.
			expect((await scim(otherToken, `/scim/v2/${otherOrg.id}/Users/${resource.id}`)).status).toBe(404);
			expect((await scim(scimToken, `${base}/Users/${resource.id}`)).status).toBe(200);

			// Patch display name, deactivate, and reactivate.
			const patched = await scim(scimToken, `${base}/Users/${resource.id}`, { Operations: [{ op: "replace", path: "displayName", value: "Renamed User" }] }, "PATCH");
			expect(patched.status).toBe(200);
			expect(await patched.json()).toMatchObject({ displayName: "Renamed User" });
			expect((await scim(scimToken, `${base}/Users/${resource.id}`, { Operations: [{ op: "replace", path: "isAdmin", value: true }] }, "PATCH")).status).toBe(400);
			const deactivated = await scim(scimToken, `${base}/Users/${resource.id}`, { Operations: [{ op: "replace", path: "active", value: false }] }, "PATCH");
			expect(deactivated.status).toBe(200);
			expect(await deactivated.json()).toMatchObject({ active: false, roles: [] });
			expect(test.db.query("SELECT COUNT(*) AS count FROM organization_members WHERE organization_id = ? AND user_id = ?", org.id, resource.id)[0].count).toBe(0);
			const reactivated = await scim(scimToken, `${base}/Users/${resource.id}`, { Operations: [{ op: "replace", path: "active", value: true }] }, "PATCH");
			expect(reactivated.status).toBe(200);
			expect(await reactivated.json()).toMatchObject({ active: true });

			// Owner protection applies to SCIM deactivation and deletion.
			test.db.execute(
				"INSERT INTO scim_identities (organization_id, user_id, external_id, user_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
				org.id, owner.id, "ext-owner", owner.email, Math.floor(Date.now() / 1000), Math.floor(Date.now() / 1000)
			);
			expect((await scim(scimToken, `${base}/Users/${owner.id}`, { Operations: [{ op: "replace", path: "active", value: false }] }, "PATCH")).status).toBe(409);
			expect((await scim(scimToken, `${base}/Users/${owner.id}`, undefined, "DELETE")).status).toBe(409);

			// Deleting a provisioned user removes membership and disables the account when it has no other organization.
			const deleted = await scim(scimToken, `${base}/Users/${resource.id}`, undefined, "DELETE");
			expect(deleted.status).toBe(204);
			expect(test.db.query("SELECT COUNT(*) AS count FROM scim_identities WHERE organization_id = ? AND user_id = ?", org.id, resource.id)[0].count).toBe(0);
			expect(test.db.query("SELECT disabled_at FROM users WHERE id = ?", resource.id)[0].disabled_at).toBeTypeOf("number");

			// Revoking the SCIM token immediately blocks SCIM requests.
			expect((await call(ownerSession, `/api/orgs/${org.id}/scim-tokens/${createdTokenBody.token.id}`, {}, "DELETE")).status).toBe(400);
			expect((await call(otherSession, `/api/orgs/${otherOrg.id}/scim-tokens/${createdTokenBody.token.id}`, { confirm: true }, "DELETE")).status).toBe(404);
			expect((await call(ownerSession, `/api/orgs/${org.id}/scim-tokens/${createdTokenBody.token.id}`, { confirm: true }, "DELETE")).status).toBe(200);
			expect((await scim(scimToken, `${base}/Users`)).status).toBe(401);
			expect((await call(ownerSession, `/api/orgs/${org.id}/scim-tokens/${createdTokenBody.token.id}`, { confirm: true }, "DELETE")).status).toBe(404);
			// A SCIM token cannot be used as an ordinary platform API key or session.
			expect((await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}`, { headers: { Authorization: `Bearer ${otherToken}` }, origin: false }), test.env, test.ctx as never)).status).toBe(401);
		} finally {
			test.cleanup();
		}
	});
});
