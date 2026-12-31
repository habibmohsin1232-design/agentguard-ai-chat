import { describe, expect, it } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { apiRequest, createTestEnv, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

async function setup() {
  const test = createTestEnv();
  const owner = await seedUser(test.db, { email: "bulk-owner@example.test" });
  const otherOwner = await seedUser(test.db, { email: "bulk-other@example.test" });
  const org = seedOrganization(test.db, { name: "Bulk Org" });
  const otherOrg = seedOrganization(test.db, { name: "Other Bulk Org" });
  seedMembership(test.db, org.id, owner.id, "owner");
  seedMembership(test.db, otherOrg.id, otherOwner.id, "owner");
  const ownerSession = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "bulk-owner-session" });
  const otherSession = await seedSession(test.db, { userId: otherOwner.id, organizationId: otherOrg.id, token: "bulk-other-session" });
  return { test, org, otherOrg, ownerSession, otherSession };
}

describe("SCIM 2.0 bulk operations", () => {
  it("creates users with bulkId references and reports partial failures", async () => {
    const { test, org, ownerSession } = await setup();
    try {
      const call = (session: { token: string; csrf: string }, path: string, body?: unknown, method?: string) =>
        handlePlatformRequest(apiRequest(path, { session, method, body }), test.env, test.ctx as never);
      const scim = (token: string, path: string, body?: unknown, method?: string) =>
        handlePlatformRequest(apiRequest(path, { method, body, headers: token ? { Authorization: `Bearer ${token}` } : {}, origin: false }), test.env, test.ctx as never);

      const mainToken = (await (await call(ownerSession, `/api/orgs/${org.id}/scim-tokens`, { name: "Bulk IdP", role: "analyst" })).json() as { value: string }).value;
      const base = `/scim/v2/${org.id}`;

      const response = await scim(mainToken, `${base}/Bulk`, {
        schemas: ["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],
        Operations: [
          { method: "POST", bulkId: "u1", path: "/Users", data: { userName: "bulk.one@example.test", displayName: "Bulk One" } },
          { method: "POST", bulkId: "u2", path: "/Users", data: { userName: "bulk.one@example.test", displayName: "Duplicate" } },
          { method: "POST", bulkId: "u3", path: "/Users", data: { userName: "bulk.three@example.test" } }
        ]
      }, "POST");

      expect(response.status).toBe(200);
      const body = await response.json() as { Operations: Array<{ status: string; bulkId?: string; response?: { id?: string } }> };
      expect(body.Operations).toHaveLength(3);
      expect(body.Operations[0].status).toBe("201");
      expect(body.Operations[1].status).toBe("409");
      expect(body.Operations[2].status).toBe("201");
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM scim_identities WHERE organization_id = ?", org.id)[0].count).toBe(2);
    } finally {
      test.cleanup();
    }
  });

  it("accepts application/scim+json bodies and reactivates a disabled account on re-provisioning", async () => {
    const { test, org, ownerSession } = await setup();
    try {
      const call = (session: { token: string; csrf: string }, path: string, body?: unknown, method?: string) =>
        handlePlatformRequest(apiRequest(path, { session, method, body }), test.env, test.ctx as never);
      const token = (await (await call(ownerSession, `/api/orgs/${org.id}/scim-tokens`, { name: "SCIM JSON IdP", role: "viewer" })).json() as { value: string }).value;
      const base = `https://agentguard.test/scim/v2/${org.id}/Users`;
      const create = await handlePlatformRequest(new Request(base, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/scim+json; charset=utf-8" },
        body: JSON.stringify({ schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"], userName: "scimjson.user@example.test", displayName: "SCIM JSON User" })
      }), test.env, test.ctx as never);
      expect(create.status).toBe(201);
      expect(create.headers.get("content-type")).toContain("application/scim+json");
      const created = await create.json() as { id: string };
      expect(test.db.query<{ disabled_at: number | null }>("SELECT disabled_at FROM users WHERE id = ?", created.id)[0].disabled_at).toBeNull();

      const removed = await handlePlatformRequest(new Request(`${base}/${created.id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      }), test.env, test.ctx as never);
      expect(removed.status).toBe(204);
      expect(test.db.query<{ disabled_at: number | null }>("SELECT disabled_at FROM users WHERE id = ?", created.id)[0].disabled_at).toBeTypeOf("number");

      const reprovisioned = await handlePlatformRequest(new Request(base, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/scim+json" },
        body: JSON.stringify({ userName: "scimjson.user@example.test", displayName: "SCIM JSON User" })
      }), test.env, test.ctx as never);
      expect(reprovisioned.status).toBe(201);
      expect(test.db.query<{ disabled_at: number | null }>("SELECT disabled_at FROM users WHERE id = ?", created.id)[0].disabled_at).toBeNull();
    } finally {
      test.cleanup();
    }
  });

  it("rejects invalid bulk requests and enforces tenant boundaries", async () => {
    const { test, org, otherOrg, ownerSession, otherSession } = await setup();
    try {
      const call = (session: { token: string; csrf: string }, path: string, body?: unknown, method?: string) =>
        handlePlatformRequest(apiRequest(path, { session, method, body }), test.env, test.ctx as never);
      const scim = (token: string, path: string, body?: unknown, method?: string) =>
        handlePlatformRequest(apiRequest(path, { method, body, headers: token ? { Authorization: `Bearer ${token}` } : {}, origin: false }), test.env, test.ctx as never);

      const mainToken = (await (await call(ownerSession, `/api/orgs/${org.id}/scim-tokens`, { name: "Bulk IdP", role: "analyst" })).json() as { value: string }).value;
      const otherToken = (await (await call(otherSession, `/api/orgs/${otherOrg.id}/scim-tokens`, { name: "Other Bulk IdP", role: "viewer" })).json() as { value: string }).value;
      const base = `/scim/v2/${org.id}`;
      const otherBase = `/scim/v2/${otherOrg.id}`;

      const invalid = await scim(mainToken, `${base}/Bulk`, { Operations: "bad" }, "POST");
      expect(invalid.status).toBe(400);

      const user = await (await scim(mainToken, `${base}/Users`, { userName: "tenant.user@example.test" }, "POST")).json() as { id: string };
      const crossTenant = await scim(otherToken, `${otherBase}/Bulk`, {
        Operations: [{ method: "DELETE", path: `/Users/${user.id}` }]
      }, "POST");
      const crossBody = await crossTenant.json() as { Operations: Array<{ status: string }> };
      expect(crossTenant.status).toBe(200);
      expect(crossBody.Operations[0].status).toBe("404");
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM scim_identities WHERE organization_id = ? AND user_id = ?", org.id, user.id)[0].count).toBe(1);
    } finally {
      test.cleanup();
    }
  });
});