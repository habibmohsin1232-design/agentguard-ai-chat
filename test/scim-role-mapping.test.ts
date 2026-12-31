import { describe, expect, it } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { apiRequest, createTestEnv, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

async function setup() {
  const test = createTestEnv();
  const owner = await seedUser(test.db, { email: "mapping-owner@example.test" });
  const otherOwner = await seedUser(test.db, { email: "mapping-other-owner@example.test" });
  const org = seedOrganization(test.db, { name: "SCIM Mapping Org" });
  const otherOrg = seedOrganization(test.db, { name: "Other SCIM Mapping Org" });
  seedMembership(test.db, org.id, owner.id, "owner");
  seedMembership(test.db, otherOrg.id, otherOwner.id, "owner");
  const ownerSession = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "mapping-owner-session" });
  const otherSession = await seedSession(test.db, { userId: otherOwner.id, organizationId: otherOrg.id, token: "mapping-other-session" });
  return { test, owner, otherOwner, org, otherOrg, ownerSession, otherSession };
}

describe("SCIM group-to-role mapping", () => {
  it("maps groups to roles with tenant isolation, validation, safe sync, owner protection, and audit events", async () => {
    const { test, owner, org, otherOrg, ownerSession, otherSession } = await setup();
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

      const mainToken = (await (await call(ownerSession, `/api/orgs/${org.id}/scim-tokens`, { name: "Main IdP", role: "analyst" })).json() as { value: string }).value;
      const otherToken = (await (await call(otherSession, `/api/orgs/${otherOrg.id}/scim-tokens`, { name: "Other IdP", role: "viewer" })).json() as { value: string }).value;
      const base = `/scim/v2/${org.id}`;
      const otherBase = `/scim/v2/${otherOrg.id}`;

      const userA = await (await scim(mainToken, `${base}/Users`, { userName: "map.a@example.test", displayName: "Map A" }, "POST")).json() as { id: string };
      const userB = await (await scim(mainToken, `${base}/Users`, { userName: "map.b@example.test", displayName: "Map B" }, "POST")).json() as { id: string };
      expect(test.db.query<{ base_role: string }>("SELECT base_role FROM scim_identities WHERE organization_id = ? AND user_id = ?", org.id, userA.id)[0].base_role).toBe("analyst");

      const createdGroup = await scim(mainToken, `${base}/Groups`, {
        displayName: "Platform Admins",
        externalId: "idp-group-admins",
        members: [{ value: userA.id }]
      }, "POST");
      expect(createdGroup.status).toBe(201);
      const group = await createdGroup.json() as { id: string };

      // Unauthorized access and invalid roles.
      expect((await call(null, `/api/orgs/${org.id}/scim-groups`)).status).toBe(401);
      expect((await scim(mainToken, `/api/orgs/${org.id}/scim-groups`)).status).toBe(401);
      const viewer = await seedUser(test.db, { email: "mapping-viewer@example.test" });
      seedMembership(test.db, org.id, viewer.id, "viewer");
      const viewerSession = await seedSession(test.db, { userId: viewer.id, organizationId: org.id, token: "mapping-viewer-session" });
      expect((await call(viewerSession, `/api/orgs/${org.id}/scim-groups`)).status).toBe(403);
      expect((await call(viewerSession, `/api/orgs/${org.id}/scim-groups/${group.id}/role-mapping`, { role: "admin" }, "PUT")).status).toBe(403);
      for (const role of ["owner", "superadmin", "", 42, null, undefined]) {
        const response = await call(ownerSession, `/api/orgs/${org.id}/scim-groups/${group.id}/role-mapping`, { role }, "PUT");
        expect(response.status).toBe(400);
      }
      expect((await call(ownerSession, `/api/orgs/${org.id}/scim-groups/missing-group/role-mapping`, { role: "admin" }, "PUT")).status).toBe(404);

      // Tenant isolation for mapping reads and writes.
      expect((await call(otherSession, `/api/orgs/${org.id}/scim-groups`)).status).toBe(404);
      expect((await call(otherSession, `/api/orgs/${otherOrg.id}/scim-groups/${group.id}/role-mapping`, { role: "admin" }, "PUT")).status).toBe(404);
      expect((await call(otherSession, `/api/orgs/${otherOrg.id}/scim-groups/${group.id}/role-mapping`, { confirm: true }, "DELETE")).status).toBe(404);

      // Create an admin mapping and check the member role and audit event.
      const mapped = await call(ownerSession, `/api/orgs/${org.id}/scim-groups/${group.id}/role-mapping`, { role: "admin" }, "PUT");
      expect(mapped.status).toBe(200);
      expect(await mapped.json()).toMatchObject({ group_id: group.id, role: "admin", created: true, updated: false });
      const roleOf = (userId: string) => test.db.query<{ role: string }>(
        "SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?", org.id, userId
      )[0]?.role;
      expect(roleOf(userA.id)).toBe("admin");
      const mappedAudit = test.db.query<{ metadata_json: string }>(
        "SELECT metadata_json FROM audit_logs WHERE organization_id = ? AND event_type = 'scim.group_role_mapped' ORDER BY rowid DESC LIMIT 1", org.id
      )[0];
      expect(JSON.parse(mappedAudit.metadata_json)).toMatchObject({ group_id: group.id, role: "admin" });

      const listed = await call(ownerSession, `/api/orgs/${org.id}/scim-groups`);
      expect(listed.status).toBe(200);
      expect(await listed.json()).toMatchObject({
        assignableRoles: ["admin", "analyst", "viewer"],
        groups: [{ group_id: group.id, display_name: "Platform Admins", member_count: 1, role: "admin" }]
      });
      const otherListed = await call(otherSession, `/api/orgs/${otherOrg.id}/scim-groups`);
      expect(await otherListed.json()).toMatchObject({ groups: [] });

      // Update the mapping and verify both role change and audit details.
      const downgraded = await call(ownerSession, `/api/orgs/${org.id}/scim-groups/${group.id}/role-mapping`, { role: "viewer" }, "PUT");
      expect(downgraded.status).toBe(200);
      expect(await downgraded.json()).toMatchObject({ role: "viewer", created: false, updated: true });
      expect(roleOf(userA.id)).toBe("viewer");
      const updatedAudit = test.db.query<{ metadata_json: string }>(
        "SELECT metadata_json FROM audit_logs WHERE organization_id = ? AND event_type = 'scim.group_role_updated' ORDER BY rowid DESC LIMIT 1", org.id
      )[0];
      expect(JSON.parse(updatedAudit.metadata_json)).toMatchObject({ group_id: group.id, role: "viewer", previous_role: "admin" });

      // Membership synchronization through SCIM groups applies the mapped role.
      const added = await scim(mainToken, `${base}/Groups/${group.id}`, {
        Operations: [{ op: "add", path: "members", value: [{ value: userB.id }] }]
      }, "PATCH");
      expect(added.status).toBe(200);
      expect(roleOf(userB.id)).toBe("viewer");
      const elevated = await call(ownerSession, `/api/orgs/${org.id}/scim-groups/${group.id}/role-mapping`, { role: "admin" }, "PUT");
      expect(elevated.status).toBe(200);
      expect(roleOf(userA.id)).toBe("admin");
      expect(roleOf(userB.id)).toBe("admin");
      const removed = await scim(mainToken, `${base}/Groups/${group.id}`, {
        Operations: [{ op: "remove", path: `members[value eq "${userA.id}"]` }]
      }, "PATCH");
      expect(removed.status).toBe(200);
      expect(roleOf(userA.id)).toBe("analyst");
      expect(roleOf(userB.id)).toBe("admin");
      const syncedAudit = test.db.query<{ metadata_json: string }>(
        "SELECT metadata_json FROM audit_logs WHERE organization_id = ? AND event_type = 'scim.member_role_synced' AND metadata_json LIKE ? ORDER BY rowid DESC LIMIT 1",
        org.id, `%${userA.id}%`
      )[0];
      expect(JSON.parse(syncedAudit.metadata_json)).toMatchObject({ user_id: userA.id, previous_role: "admin", role: "analyst", source: "group_updated" });

      // The organization owner can never be changed by SCIM mappings.
      const now = Math.floor(Date.now() / 1000);
      test.db.execute(
        "INSERT INTO scim_identities (organization_id, user_id, external_id, user_name, base_role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        org.id, owner.id, "ext-owner", owner.email, "viewer", now, now
      );
      test.db.execute(
        "INSERT INTO scim_group_members (organization_id, group_id, user_id, created_at) VALUES (?, ?, ?, ?)",
        org.id, group.id, owner.id, now
      );
      const beforeOwnerAttempts = test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'scim.member_role_synced' AND metadata_json LIKE ?", org.id, `%${owner.id}%`)[0].count;
      expect((await call(ownerSession, `/api/orgs/${org.id}/scim-groups/${group.id}/role-mapping`, { role: "viewer" }, "PUT")).status).toBe(200);
      expect(roleOf(owner.id)).toBe("owner");
      const afterOwnerAttempts = test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'scim.member_role_synced' AND metadata_json LIKE ?", org.id, `%${owner.id}%`)[0].count;
      expect(afterOwnerAttempts).toBe(beforeOwnerAttempts);

      // Deleting a mapping requires confirmation, restores base roles, and is audited.
      expect((await call(ownerSession, `/api/orgs/${org.id}/scim-groups/${group.id}/role-mapping`, {}, "DELETE")).status).toBe(400);
      const unmapped = await call(ownerSession, `/api/orgs/${org.id}/scim-groups/${group.id}/role-mapping`, { confirm: true }, "DELETE");
      expect(unmapped.status).toBe(200);
      expect(roleOf(userB.id)).toBe("analyst");
      expect(roleOf(owner.id)).toBe("owner");
      expect((await call(ownerSession, `/api/orgs/${org.id}/scim-groups/${group.id}/role-mapping`, { confirm: true }, "DELETE")).status).toBe(404);
      const unmappedAudit = test.db.query<{ metadata_json: string }>(
        "SELECT metadata_json FROM audit_logs WHERE organization_id = ? AND event_type = 'scim.group_role_unmapped' ORDER BY rowid DESC LIMIT 1", org.id
      )[0];
      expect(JSON.parse(unmappedAudit.metadata_json)).toMatchObject({ group_id: group.id, previous_role: "viewer" });

      // Deleting a group removes its mapping and restores the base role for former members.
      expect((await call(ownerSession, `/api/orgs/${org.id}/scim-groups/${group.id}/role-mapping`, { role: "admin" }, "PUT")).status).toBe(200);
      expect(roleOf(userB.id)).toBe("admin");
      expect((await scim(mainToken, `${base}/Groups/${group.id}`, undefined, "DELETE")).status).toBe(204);
      expect(roleOf(userB.id)).toBe("analyst");
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM scim_group_role_mappings WHERE organization_id = ? AND group_id = ?", org.id, group.id)[0].count).toBe(0);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM scim_group_role_mappings WHERE organization_id = ?", otherOrg.id)[0].count).toBe(0);

      // Other tenant users and groups were never affected.
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM scim_group_members WHERE organization_id = ?", otherOrg.id)[0].count).toBe(0);
      expect((await scim(otherToken, `${otherBase}/Groups`)).status).toBe(200);

      // Every mapping create, update, and delete is audited and queued for SIEM outbox.
      const auditCount = (eventType: string) => test.db.query<{ count: number }>(
        "SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = ?", org.id, eventType
      )[0].count;
      const outboxCount = (eventType: string) => test.db.query<{ count: number }>(
        "SELECT COUNT(*) AS count FROM security_event_outbox WHERE organization_id = ? AND event_type = ?", org.id, eventType
      )[0].count;
      expect(auditCount("scim.group_role_mapped")).toBe(2);
      expect(auditCount("scim.group_role_updated")).toBe(3);
      expect(auditCount("scim.group_role_unmapped")).toBe(1);
      expect(auditCount("scim.member_role_synced")).toBeGreaterThan(0);
      expect(outboxCount("scim.group_role_mapped")).toBe(2);
      expect(outboxCount("scim.group_role_updated")).toBe(3);
      expect(outboxCount("scim.group_role_unmapped")).toBe(1);
    } finally {
      test.cleanup();
    }
  });
});
