import { describe, expect, it, vi } from "vitest";
import { computeAuditArchiveDigest } from "../src/audit-archive";
import { handlePlatformRequest } from "../src/platform";
import { apiRequest, createTestEnv, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

function insertAudit(
	db: ReturnType<typeof createTestEnv>["db"],
	options: { id: string; organizationId: string; actorId: string | null; eventType: string; metadata?: string; createdAt: number }
) {
	db.execute(
		"INSERT INTO audit_logs (id, organization_id, actor_user_id, event_type, metadata_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
		options.id,
		options.organizationId,
		options.actorId,
		options.eventType,
		options.metadata ?? "{}",
		options.createdAt
	);
}

async function setup() {
	const test = createTestEnv({ auditArchiveAfterDays: "30" });
	const owner = await seedUser(test.db, { email: "archive-owner@example.test" });
	const admin = await seedUser(test.db, { email: "archive-admin@example.test" });
	const analyst = await seedUser(test.db, { email: "archive-analyst@example.test" });
	const viewer = await seedUser(test.db, { email: "archive-viewer@example.test" });
	const otherOwner = await seedUser(test.db, { email: "archive-other@example.test" });
	const org = seedOrganization(test.db, { name: "Archive Org" });
	const otherOrg = seedOrganization(test.db, { name: "Other Archive Org" });
	seedMembership(test.db, org.id, owner.id, "owner");
	seedMembership(test.db, org.id, admin.id, "admin");
	seedMembership(test.db, org.id, analyst.id, "analyst");
	seedMembership(test.db, org.id, viewer.id, "viewer");
	seedMembership(test.db, otherOrg.id, otherOwner.id, "owner");
	const ownerSession = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "archive-owner-session" });
	const adminSession = await seedSession(test.db, { userId: admin.id, organizationId: org.id, token: "archive-admin-session" });
	const analystSession = await seedSession(test.db, { userId: analyst.id, organizationId: org.id, token: "archive-analyst-session" });
	const viewerSession = await seedSession(test.db, { userId: viewer.id, organizationId: org.id, token: "archive-viewer-session" });
	const otherOwnerSession = await seedSession(test.db, { userId: otherOwner.id, organizationId: otherOrg.id, token: "archive-other-session" });
	return { test, owner, admin, analyst, viewer, otherOwner, org, otherOrg, ownerSession, adminSession, analystSession, viewerSession, otherOwnerSession };
}

describe("audit log retention and archival", () => {
	it("seals only old organization-scoped events into an immutable verified archive without deleting logs", async () => {
		const { test, owner, otherOwner, org, otherOrg, ownerSession, adminSession, analystSession, viewerSession, otherOwnerSession } = await setup();
		try {
			const now = Math.floor(Date.now() / 1000);
			const old = now - 40 * 86400;
			insertAudit(test.db, { id: "old-1", organizationId: org.id, actorId: owner.id, eventType: "auth.login", createdAt: old });
			insertAudit(test.db, { id: "old-2", organizationId: org.id, actorId: owner.id, eventType: "assessment.created", metadata: '{"assessment_id":"a1"}', createdAt: old + 60 });
			insertAudit(test.db, { id: "recent-1", organizationId: org.id, actorId: owner.id, eventType: "auth.logout", createdAt: now - 3600 });
			insertAudit(test.db, { id: "other-old", organizationId: otherOrg.id, actorId: otherOwner.id, eventType: "auth.login", metadata: '{"tenant":"other"}', createdAt: old });
			const auditCountBefore = test.db.query("SELECT COUNT(*) AS count FROM audit_logs")[0].count;

			for (const session of [analystSession, viewerSession]) {
				const denied = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/archives`, {
					session,
					body: { confirm: true }
				}), test.env, test.ctx as never);
				expect(denied.status).toBe(403);
			}
			const crossTenant = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/archives`, {
				session: otherOwnerSession,
				body: { confirm: true }
			}), test.env, test.ctx as never);
			expect(crossTenant.status).toBe(404);
			const missingConfirm = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/archives`, {
				session: adminSession,
				body: {}
			}), test.env, test.ctx as never);
			expect(missingConfirm.status).toBe(400);

			const created = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/archives`, {
				session: adminSession,
				body: { confirm: true }
			}), test.env, test.ctx as never);
			expect(created.status).toBe(201);
			const archive = await created.json() as {
				id: string; organization_id: string; period_start: number; period_end: number;
				event_count: number; digest_sha256: string; created_by: string; created_at: number;
			};
			expect(archive.organization_id).toBe(org.id);
			expect(archive.event_count).toBe(2);
			expect(archive.period_start).toBe(0);
			expect(archive.period_end).toBeGreaterThan(old + 60);
			expect(archive.period_end).toBeLessThan(now);
			expect(archive.digest_sha256).toMatch(/^[A-Za-z0-9_-]{43}$/);

			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs")[0].count).toBe(auditCountBefore + 1);
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND id IN ('old-1','old-2','recent-1')", org.id)[0].count).toBe(3);
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'audit.archived'", org.id)[0].count).toBe(1);

			const listed = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/archives`, { session: ownerSession }), test.env, test.ctx as never);
			expect(listed.status).toBe(200);
			const listBody = await listed.json() as { archives: Array<Record<string, unknown>> };
			expect(listBody.archives).toHaveLength(1);
			const listJson = JSON.stringify(listBody);
			expect(listJson).not.toContain("entries_json");
			expect(listJson).not.toContain("old-1");
			expect(listJson).not.toContain("other-old");

			const detail = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/archives/${archive.id}`, { session: ownerSession }), test.env, test.ctx as never);
			expect(detail.status).toBe(200);
			const detailBody = await detail.json() as {
				verified: boolean;
				entries: Array<{ id: string; organization_id?: string }>;
				archive: { id: string; digest_sha256: string };
			};
			expect(detailBody.verified).toBe(true);
			expect(detailBody.entries.map(entry => entry.id)).toEqual(["old-1", "old-2"]);
			expect(detailBody.entries.every(entry => !JSON.stringify(entry).includes(otherOrg.id))).toBe(true);
			const expectedDigest = await computeAuditArchiveDigest({
				organizationId: org.id,
				periodStart: archive.period_start,
				periodEnd: archive.period_end,
				entries: detailBody.entries as never
			});
			expect(expectedDigest).toBe(archive.digest_sha256);

			const otherTenantArchive = await handlePlatformRequest(apiRequest(`/api/orgs/${otherOrg.id}/audit-logs/archives/${archive.id}`, {
				session: otherOwnerSession
			}), test.env, test.ctx as never);
			expect(otherTenantArchive.status).toBe(404);
			const wrongTenantPath = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/archives/${archive.id}`, {
				session: otherOwnerSession
			}), test.env, test.ctx as never);
			expect(wrongTenantPath.status).toBe(404);

			expect(() => test.db.execute("UPDATE audit_archives SET digest_sha256 = 'changed' WHERE id = ?", archive.id)).toThrow(/append-only/);
			expect(() => test.db.execute("DELETE FROM audit_archives WHERE id = ?", archive.id)).toThrow(/append-only/);
		} finally {
			test.cleanup();
		}
	});

	it("rejects tampered archive digests and keeps archive windows non-overlapping", async () => {
		const { test, owner, org, ownerSession } = await setup();
		const errorSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
		try {
			const now = Math.floor(Date.now() / 1000);
			const old = now - 40 * 86400;
			insertAudit(test.db, { id: "old-1", organizationId: org.id, actorId: owner.id, eventType: "auth.login", createdAt: old });

			const forged = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/archives`, {
				session: ownerSession,
				body: { confirm: true }
			}), test.env, test.ctx as never);
			expect(forged.status).toBe(201);
			const firstArchive = await forged.json() as { id: string; period_end: number };

			// Overlapping archive windows are rejected by the database trigger.
			expect(() => test.db.execute(
				"INSERT INTO audit_archives (id, organization_id, period_start, period_end, event_count, digest_sha256, entries_json, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
				"overlap-archive",
				org.id,
				0,
				old + 100,
				1,
				"digest",
				"[]",
				owner.id,
				now
			)).toThrow(/overlap/);

			// A forged row outside existing windows with a missing/mismatched HMAC must never return its entries.
			test.db.execute(
				"INSERT INTO audit_archives (id, organization_id, period_start, period_end, event_count, digest_sha256, hmac_sha256, entries_json, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
				"forged-archive",
				org.id,
				now + 1000,
				now + 2000,
				1,
				"forged-digest",
				null,
				JSON.stringify([{ id: "secret-entry", actor_user_id: null, event_type: "secret.event", metadata_json: '{"secret":"do-not-return"}', created_at: old }]),
				owner.id,
				now
			);
			const tampered = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/archives/forged-archive`, {
				session: ownerSession
			}), test.env, test.ctx as never);
			expect(tampered.status).toBe(409);
			const tamperedBody = await tampered.text();
			expect(tamperedBody).not.toContain("secret-entry");
			expect(tamperedBody).not.toContain("do-not-return");
			expect(errorSpy.mock.calls.flat().join(" ")).toContain("audit_archive_integrity");

			const duplicate = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/archives`, {
				session: ownerSession,
				body: { confirm: true }
			}), test.env, test.ctx as never);
			expect(duplicate.status).toBe(400);

			// Lowering the archive age includes newer eligible events and excludes events before the previous watermark.
			test.env.AUDIT_ARCHIVE_AFTER_DAYS = "1";
			insertAudit(test.db, { id: "between", organizationId: org.id, actorId: owner.id, eventType: "member.invited", createdAt: firstArchive.period_end + 100 });
			insertAudit(test.db, { id: "before-watermark", organizationId: org.id, actorId: owner.id, eventType: "member.removed", createdAt: firstArchive.period_end - 100 });
			const second = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/archives`, {
				session: ownerSession,
				body: { confirm: true }
			}), test.env, test.ctx as never);
			expect(second.status).toBe(201);
			const secondArchive = await second.json() as { id: string; event_count: number; period_start: number };
			expect(secondArchive.event_count).toBe(1);
			expect(secondArchive.period_start).toBe(firstArchive.period_end);
			const secondDetail = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/archives/${secondArchive.id}`, {
				session: ownerSession
			}), test.env, test.ctx as never);
			const secondDetailBody = await secondDetail.json() as { entries: Array<{ id: string }> };
			expect(secondDetailBody.entries.map(entry => entry.id)).toEqual(["between"]);
		} finally {
			errorSpy.mockRestore();
			test.cleanup();
		}
	});

	it("requires confirmed archive requests and preserves archives after organization deletion", async () => {
		const { test, owner, org, ownerSession } = await setup();
		try {
			const now = Math.floor(Date.now() / 1000);
			insertAudit(test.db, { id: "old-1", organizationId: org.id, actorId: owner.id, eventType: "auth.login", createdAt: now - 40 * 86400 });
			const missing = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/archives`, {
				session: ownerSession,
				body: {}
			}), test.env, test.ctx as never);
			expect(missing.status).toBe(400);
			const created = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/archives`, {
				session: ownerSession,
				body: { confirm: true }
			}), test.env, test.ctx as never);
			expect(created.status).toBe(201);
			const archiveId = (await created.json() as { id: string }).id;
			const deleted = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}`, {
				method: "DELETE",
				session: ownerSession,
				body: { confirm: org.name, password: "known-password-123456" }
			}), test.env, test.ctx as never);
			expect(deleted.status).toBe(200);
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_archives WHERE id = ? AND organization_id = ?", archiveId, org.id)[0].count).toBe(1);
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ?", org.id)[0].count).toBeGreaterThan(0);
		} finally {
			test.cleanup();
		}
	});
});
