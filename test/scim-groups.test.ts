import { describe, expect, it } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { apiRequest, createTestEnv, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

async function setup() {
  const test = createTestEnv();
  const owner = await seedUser(test.db, { email: "group-owner@example.test" });
  const otherOwner = await seedUser(test.db, { email: "group-other@example.test" });
  const org = seedOrganization(test.db, { name: "SCIM Groups Org" });
  const otherOrg = seedOrganization(test.db, { name: "Other SCIM Groups Org" });
  seedMembership(test.db, org.id, owner.id, "owner");
  seedMembership(test.db, otherOrg.id, otherOwner.id, "owner");
  const ownerSession = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "group-owner-session" });
  const otherSession = await seedSession(test.db, { userId: otherOwner.id, organizationId: otherOrg.id, token: "group-other-session" });
  return { test, org, otherOrg, ownerSession, otherSession };
}

describe("SCIM 2.0 Groups and membership deprovisioning", () => {
  it("manages group lifecycle, membership synchronization, tenant isolation, and deprovision cleanup", async () => {
    const { test, org, otherOrg, ownerSession, otherSession } = await setup();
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

      const mainToken = (await (await call(ownerSession, `/api/orgs/${org.id}/scim-tokens`, { name: "Main IdP", role: "analyst" })).json() as { value: string }).value;
      const otherToken = (await (await call(otherSession, `/api/orgs/${otherOrg.id}/scim-tokens`, { name: "Other IdP", role: "viewer" })).json() as { value: string }).value;
      const base = `/scim/v2/${org.id}`;
      const otherBase = `/scim/v2/${otherOrg.id}`;

      const userA = await (await scim(mainToken, `${base}/Users`, { userName: "group.a@example.test", displayName: "Group A" }, "POST")).json() as { id: string };
      const userB = await (await scim(mainToken, `${base}/Users`, { userName: "group.b@example.test", displayName: "Group B" }, "POST")).json() as { id: string };
      const userC = await (await scim(mainToken, `${base}/Users`, { userName: "group.c@example.test", displayName: "Group C" }, "POST")).json() as { id: string };
      const otherUser = await (await scim(otherToken, `${otherBase}/Users`, { userName: "group.other@example.test" }, "POST")).json() as { id: string };

      // Empty list and metadata.
      const empty = await scim(mainToken, `${base}/Groups`);
      expect(empty.status).toBe(200);
      expect(await empty.json()).toMatchObject({ totalResults: 0, itemsPerPage: 0, Resources: [] });

      // Validation errors.
      expect((await scim(mainToken, `${base}/Groups`, { displayName: "" }, "POST")).status).toBe(400);
      expect((await scim(mainToken, `${base}/Groups`, { displayName: "Bad members", members: "not-an-array" }, "POST")).status).toBe(400);
      expect((await scim(mainToken, `${base}/Groups`, { displayName: "Cross tenant member", members: [{ value: otherUser.id }] }, "POST")).status).toBe(400);
      expect((await scim(mainToken, `${base}/Groups`, { displayName: "Bad member shape", members: [{}] }, "POST")).status).toBe(400);
      expect((await scim(mainToken, `${base}/Groups`, { displayName: "Bad external", externalId: 12 }, "POST")).status).toBe(400);

      // Create a group with members.
      const created = await scim(mainToken, `${base}/Groups`, {
        displayName: "Security Operations",
        externalId: "idp-group-001",
        members: [{ value: userA.id }, { value: userB.id }]
      }, "POST");
      expect(created.status).toBe(201);
      expect(created.headers.get("content-type")).toContain("application/scim+json");
      const group = await created.json() as { id: string; displayName: string; externalId: string; members: Array<{ value: string; display: string }>; meta: { resourceType: string; location: string } };
      expect(group.displayName).toBe("Security Operations");
      expect(group.externalId).toBe("idp-group-001");
      expect(group.members.map(member => member.value).sort()).toEqual([userA.id, userB.id].sort());
      expect(group.meta.resourceType).toBe("Group");
      expect(group.meta.location).toContain(`${base}/Groups/`);
      expect(created.headers.get("location")).toBe(group.meta.location);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM scim_group_members WHERE organization_id = ? AND group_id = ?", org.id, group.id)[0].count).toBe(2);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'scim.group_created'", org.id)[0].count).toBe(1);

      // Uniqueness and lookup.
      expect((await scim(mainToken, `${base}/Groups`, { displayName: "Security Operations" }, "POST")).status).toBe(409);
      expect((await scim(mainToken, `${base}/Groups`, { displayName: "Another Group", externalId: "idp-group-001" }, "POST")).status).toBe(409);
      const filterName = await scim(mainToken, `${base}/Groups?filter=${encodeURIComponent('displayName eq "Security Operations"')}`);
      expect(await filterName.json()).toMatchObject({ totalResults: 1, itemsPerPage: 1 });
      const filterExternal = await scim(mainToken, `${base}/Groups?filter=${encodeURIComponent('externalId eq "idp-group-001"')}`);
      expect(await filterExternal.json()).toMatchObject({ totalResults: 1 });
      expect((await scim(mainToken, `${base}/Groups?filter=${encodeURIComponent('members eq "x"')}`)).status).toBe(400);
      const paged = await scim(mainToken, `${base}/Groups?startIndex=1&count=1`);
      expect(await paged.json()).toMatchObject({ totalResults: 1, startIndex: 1, itemsPerPage: 1, Resources: [{ id: group.id }] });
      expect((await scim(mainToken, `${base}/Groups?startIndex=50&count=10`)).status).toBe(200);

      // Tenant isolation.
      expect((await scim(mainToken, `/scim/v2/${otherOrg.id}/Groups`)).status).toBe(401);
      expect((await scim(otherToken, `${otherBase}/Groups/${group.id}`)).status).toBe(404);
      expect((await scim(mainToken, `${base}/Groups/${group.id}`)).status).toBe(200);
      expect((await scim(mainToken, `${base}/Groups/${otherUser.id}`)).status).toBe(404);

      // PATCH add member.
      const added = await scim(mainToken, `${base}/Groups/${group.id}`, {
        Operations: [{ op: "add", path: "members", value: [{ value: userC.id }] }]
      }, "PATCH");
      expect(added.status).toBe(200);
      expect((await added.json() as { members: unknown[] }).members).toHaveLength(3);

      // PATCH remove member by path filter.
      const removed = await scim(mainToken, `${base}/Groups/${group.id}`, {
        Operations: [{ op: "remove", path: `members[value eq "${userB.id}"]` }]
      }, "PATCH");
      expect(removed.status).toBe(200);
      expect((await removed.json() as { members: Array<{ value: string }> }).members.map(member => member.value).sort()).toEqual([userA.id, userC.id].sort());

      // PATCH replace displayName with object value and no path.
      const renamed = await scim(mainToken, `${base}/Groups/${group.id}`, {
        Operations: [{ op: "replace", value: { displayName: "SOC Team", externalId: "idp-group-002" } }]
      }, "PATCH");
      expect(renamed.status).toBe(200);
      expect(await renamed.json()).toMatchObject({ displayName: "SOC Team", externalId: "idp-group-002" });

      // Invalid patch operations.
      expect((await scim(mainToken, `${base}/Groups/${group.id}`, { Operations: [{ op: "replace", path: "unknown", value: "x" }] }, "PATCH")).status).toBe(400);
      expect((await scim(mainToken, `${base}/Groups/${group.id}`, { Operations: [{ op: "move", path: "displayName", value: "x" }] }, "PATCH")).status).toBe(400);
      expect((await scim(mainToken, `${base}/Groups/${group.id}`, { Operations: "bad" }, "PATCH")).status).toBe(400);
      expect((await scim(mainToken, `${base}/Groups/${group.id}`, { Operations: [{ op: "add", path: "members", value: [{ value: otherUser.id }] }] }, "PATCH")).status).toBe(400);

      // PUT replaces members and fields.
      const replaced = await scim(mainToken, `${base}/Groups/${group.id}`, {
        displayName: "SOC Team",
        externalId: "idp-group-002",
        members: [{ value: userB.id }, { value: userC.id }]
      }, "PUT");
      expect(replaced.status).toBe(200);
      expect((await replaced.json() as { members: Array<{ value: string }> }).members.map(member => member.value).sort()).toEqual([userB.id, userC.id].sort());
      expect((await scim(mainToken, `${base}/Groups/${group.id}`, { displayName: "Missing members" }, "PUT")).status).toBe(400);

      // Deprovisioning removes group membership and disables linked SSO identities.
      const now = Math.floor(Date.now() / 1000);
      test.db.execute(
        "INSERT INTO sso_identities (id, user_id, organization_id, issuer, subject, email, created_at, last_login_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        "sso-group-link", userB.id, org.id, `saml:${org.id}:https://idp.example.test`, "group.b@example.test", "group.b@example.test", now, now
      );
      const deactivated = await scim(mainToken, `${base}/Users/${userB.id}`, { Operations: [{ op: "replace", path: "active", value: false }] }, "PATCH");
      expect(deactivated.status).toBe(200);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM scim_group_members WHERE organization_id = ? AND user_id = ?", org.id, userB.id)[0].count).toBe(0);
      expect(test.db.query<{ disabled_at: number | null }>("SELECT disabled_at FROM sso_identities WHERE id = ?", "sso-group-link")[0].disabled_at).toBeTypeOf("number");
      expect(test.db.query<{ role: string }>("SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?", org.id, userB.id)).toHaveLength(0);
      const groupAfter = await scim(mainToken, `${base}/Groups/${group.id}`);
      expect((await groupAfter.json() as { members: Array<{ value: string }> }).members.map(member => member.value)).toEqual([userC.id]);

      const reactivated = await scim(mainToken, `${base}/Users/${userB.id}`, { Operations: [{ op: "replace", path: "active", value: true }] }, "PATCH");
      expect(reactivated.status).toBe(200);
      expect(test.db.query<{ disabled_at: number | null }>("SELECT disabled_at FROM sso_identities WHERE id = ?", "sso-group-link")[0].disabled_at).toBeNull();
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM scim_group_members WHERE organization_id = ? AND user_id = ?", org.id, userB.id)[0].count).toBe(0);

      // Deleting a group removes its memberships and is tenant scoped.
      expect((await scim(otherToken, `${otherBase}/Groups/${group.id}`, undefined, "DELETE")).status).toBe(404);
      expect((await scim(mainToken, `${base}/Groups/${group.id}`, undefined, "DELETE")).status).toBe(204);
      expect((await scim(mainToken, `${base}/Groups/${group.id}`)).status).toBe(404);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM scim_group_members WHERE organization_id = ?", org.id)[0].count).toBe(0);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'scim.group_deleted'", org.id)[0].count).toBe(1);

      // Deleting a user also removes any remaining group memberships.
      const second = await scim(mainToken, `${base}/Groups`, { displayName: "Remaining", members: [{ value: userC.id }] }, "POST");
      const secondGroup = await second.json() as { id: string };
      expect((await scim(mainToken, `${base}/Users/${userC.id}`, undefined, "DELETE")).status).toBe(204);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM scim_group_members WHERE organization_id = ? AND group_id = ?", org.id, secondGroup.id)[0].count).toBe(0);
      expect((await scim(mainToken, `${base}/Groups/${secondGroup.id}`)).status).toBe(200);
    } finally {
      test.cleanup();
    }
  });
});
