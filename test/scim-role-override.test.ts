import { describe, expect, it } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { apiRequest, createTestEnv, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

async function setup() {
  const test = createTestEnv();
  const owner = await seedUser(test.db, { email: "override-owner@example.test" });
  const org = seedOrganization(test.db, { name: "SCIM Override Org" });
  seedMembership(test.db, org.id, owner.id, "owner");
  const ownerSession = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "override-owner-session" });
  return { test, owner, org, ownerSession };
}

describe("SCIM manual role override protection", () => {
  it("preserves an owner manual override during SCIM synchronization and allows clearing it", async () => {
    const { test, owner, org, ownerSession } = await setup();
    try {
      const call = (session: { token: string; csrf: string } | null, path: string, body?: unknown, method?: string) =>
        handlePlatformRequest(apiRequest(path, { session: session ?? undefined, method, body }), test.env, test.ctx as never);
      const scim = (token: string, path: string, body?: unknown, method?: string) =>
        handlePlatformRequest(apiRequest(path, {
          method,
          body,
          headers: { Authorization: `Bearer ${token}` },
          origin: false
        }), test.env, test.ctx as never);

      const token = (await (await call(ownerSession, `/api/orgs/${org.id}/scim-tokens`, { name: "IdP", role: "analyst" })).json() as { value: string }).value;
      const base = `/scim/v2/${org.id}`;
      const user = await (await scim(token, `${base}/Users`, { userName: "override.user@example.test", displayName: "Override User" }, "POST")).json() as { id: string };

      const groupResponse = await scim(token, `${base}/Groups`, {
        displayName: "Override Admins",
        members: [{ value: user.id }]
      }, "POST");
      const group = await groupResponse.json() as { id: string };

      await call(ownerSession, `/api/orgs/${org.id}/scim-groups/${group.id}/role-mapping`, { role: "admin" }, "PUT");
      const roleOf = (userId: string) => test.db.query<{ role: string }>(
        "SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?", org.id, userId
      )[0]?.role;
      expect(roleOf(user.id)).toBe("admin");

      // Manual owner change creates a protected override.
      const changed = await call(ownerSession, `/api/orgs/${org.id}/members/${user.id}`, { role: "viewer" }, "PATCH");
      expect(changed.status).toBe(200);
      expect(roleOf(user.id)).toBe("viewer");
      expect(test.db.query<{ manual_role_override: number }>(
        "SELECT manual_role_override FROM organization_members WHERE organization_id = ? AND user_id = ?", org.id, user.id
      )[0].manual_role_override).toBe(1);

      // Later SCIM synchronization must not overwrite the protected role.
      await scim(token, `${base}/Groups/${group.id}`, {
        Operations: [{ op: "remove", path: `members[value eq "${user.id}"]` }]
      }, "PATCH");
      expect(roleOf(user.id)).toBe("viewer");

      // Clearing the override allows SCIM management again.
      const cleared = await call(ownerSession, `/api/orgs/${org.id}/members/${user.id}`, { clearRoleOverride: true }, "PATCH");
      expect(cleared.status).toBe(200);
      expect(test.db.query<{ manual_role_override: number }>(
        "SELECT manual_role_override FROM organization_members WHERE organization_id = ? AND user_id = ?", org.id, user.id
      )[0].manual_role_override).toBe(0);

      // After clearing, adding the user back to the mapped SCIM group updates the role.
      await scim(token, `${base}/Groups/${group.id}`, {
        Operations: [{ op: "add", path: "members", value: [{ value: user.id }] }]
      }, "PATCH");
      expect(roleOf(user.id)).toBe("admin");

      // Member removal cleans up override state.
      const removed = await call(ownerSession, `/api/orgs/${org.id}/members/${user.id}`, undefined, "DELETE");
      // DELETE requires confirmation; send it.
      const removedConfirmed = await call(ownerSession, `/api/orgs/${org.id}/members/${user.id}`, { confirm: true }, "DELETE");
      expect(removedConfirmed.status).toBe(200);
      expect(test.db.query<{ count: number }>(
        "SELECT COUNT(*) AS count FROM organization_members WHERE organization_id = ? AND user_id = ?", org.id, user.id
      )[0].count).toBe(0);
    } finally {
      test.cleanup();
    }
  });

  it("preserves normal SCIM behavior when no manual override exists", async () => {
    const { test, owner, org, ownerSession } = await setup();
    try {
      const call = (session: { token: string; csrf: string } | null, path: string, body?: unknown, method?: string) =>
        handlePlatformRequest(apiRequest(path, { session: session ?? undefined, method, body }), test.env, test.ctx as never);
      const scim = (token: string, path: string, body?: unknown, method?: string) =>
        handlePlatformRequest(apiRequest(path, {
          method,
          body,
          headers: { Authorization: `Bearer ${token}` },
          origin: false
        }), test.env, test.ctx as never);

      const token = (await (await call(ownerSession, `/api/orgs/${org.id}/scim-tokens`, { name: "IdP", role: "analyst" })).json() as { value: string }).value;
      const base = `/scim/v2/${org.id}`;
      const user = await (await scim(token, `${base}/Users`, { userName: "normal.user@example.test", displayName: "Normal User" }, "POST")).json() as { id: string };
      const groupResponse = await scim(token, `${base}/Groups`, {
        displayName: "Normal Admins",
        members: [{ value: user.id }]
      }, "POST");
      const group = await groupResponse.json() as { id: string };
      await call(ownerSession, `/api/orgs/${org.id}/scim-groups/${group.id}/role-mapping`, { role: "admin" }, "PUT");
      const roleOf = (userId: string) => test.db.query<{ role: string }>(
        "SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?", org.id, userId
      )[0]?.role;
      expect(roleOf(user.id)).toBe("admin");

      await scim(token, `${base}/Groups/${group.id}`, {
        Operations: [{ op: "remove", path: `members[value eq "${user.id}"]` }]
      }, "PATCH");
      expect(roleOf(user.id)).toBe("analyst");
    } finally {
      test.cleanup();
    }
  });

  it("never allows SCIM to promote or demote an organization owner", async () => {
    const { test, owner, org, ownerSession } = await setup();
    try {
      const call = (session: { token: string; csrf: string } | null, path: string, body?: unknown, method?: string) =>
        handlePlatformRequest(apiRequest(path, { session: session ?? undefined, method, body }), test.env, test.ctx as never);
      const scim = (token: string, path: string, body?: unknown, method?: string) =>
        handlePlatformRequest(apiRequest(path, {
          method,
          body,
          headers: { Authorization: `Bearer ${token}` },
          origin: false
        }), test.env, test.ctx as never);

      const token = (await (await call(ownerSession, `/api/orgs/${org.id}/scim-tokens`, { name: "IdP", role: "analyst" })).json() as { value: string }).value;
      const base = `/scim/v2/${org.id}`;
      const now = Math.floor(Date.now() / 1000);
      test.db.execute(
        "INSERT INTO scim_identities (organization_id, user_id, external_id, user_name, base_role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        org.id, owner.id, "ext-owner", owner.email, "viewer", now, now
      );
      const groupResponse = await scim(token, `${base}/Groups`, { displayName: "Owner Group", members: [{ value: owner.id }] }, "POST");
      const group = await groupResponse.json() as { id: string };
      const before = test.db.query<{ count: number }>(
        "SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'scim.member_role_synced' AND metadata_json LIKE ?",
        org.id, `%${owner.id}%`
      )[0].count;
      await call(ownerSession, `/api/orgs/${org.id}/scim-groups/${group.id}/role-mapping`, { role: "viewer" }, "PUT");
      const after = test.db.query<{ count: number }>(
        "SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'scim.member_role_synced' AND metadata_json LIKE ?",
        org.id, `%${owner.id}%`
      )[0].count;
      expect(after).toBe(before);
      expect(test.db.query<{ role: string }>(
        "SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?", org.id, owner.id
      )[0].role).toBe("owner");
    } finally {
      test.cleanup();
    }
  });
  it("keeps a manual change made while SCIM role synchronization is in flight", async () => {
    const { test, org, ownerSession } = await setup();
    const originalPrepareMethod = test.db.prepare;
    const originalPrepare = test.db.prepare.bind(test.db);
    try {
      const call = (path: string, body?: unknown, method?: string) =>
        handlePlatformRequest(apiRequest(path, { session: ownerSession, method, body }), test.env, test.ctx as never);
      const scim = (token: string, path: string, body?: unknown, method?: string) =>
        handlePlatformRequest(apiRequest(path, {
          method,
          body,
          headers: { Authorization: `Bearer ${token}` },
          origin: false
        }), test.env, test.ctx as never);

      const token = (await (await call(`/api/orgs/${org.id}/scim-tokens`, { name: "IdP", role: "analyst" })).json() as { value: string }).value;
      const base = `/scim/v2/${org.id}`;
      const user = await (await scim(token, `${base}/Users`, { userName: "race.user@example.test", displayName: "Race User" }, "POST")).json() as { id: string };
      const group = await (await scim(token, `${base}/Groups`, {
        displayName: "Race Admins",
        members: [{ value: user.id }]
      }, "POST")).json() as { id: string };
      await call(`/api/orgs/${org.id}/scim-groups/${group.id}/role-mapping`, { role: "admin" }, "PUT");
      expect(test.db.query<{ role: string }>("SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?", org.id, user.id)[0].role).toBe("admin");

      let raced = false;
      const database = test.db as unknown as { prepare: (sql: string) => any };
      database.prepare = (sql: string) => {
        const statement = originalPrepare(sql);
        if (!raced && sql.includes("UPDATE organization_members SET role = ?") && sql.includes("COALESCE(manual_role_override, 0) = 0")) {
          return {
            bind: (...values: unknown[]) => ({
              run: async () => {
                raced = true;
                test.db.execute(
                  "UPDATE organization_members SET role = 'viewer', manual_role_override = 1 WHERE organization_id = ? AND user_id = ?",
                  org.id, user.id
                );
                return statement.bind(...values).run();
              }
            })
          };
        }
        return statement;
      };

      const updated = await scim(token, `${base}/Groups/${group.id}`, {
        Operations: [{ op: "remove", path: `members[value eq "${user.id}"]` }]
      }, "PATCH");
      expect(updated.status).toBe(200);
      expect(raced).toBe(true);
      expect(test.db.query<{ role: string; manual_role_override: number }>(
        "SELECT role, manual_role_override FROM organization_members WHERE organization_id = ? AND user_id = ?", org.id, user.id
      )[0]).toEqual({ role: "viewer", manual_role_override: 1 });
    } finally {
      (test.db as unknown as { prepare: typeof test.db.prepare }).prepare = originalPrepareMethod;
      test.cleanup();
    }
  });

});
