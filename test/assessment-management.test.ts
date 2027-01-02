import { describe, expect, it } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { apiRequest, createTestEnv, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

const FINDINGS = JSON.stringify({
	outcome: "no_configuration_risks_detected",
	summary: { total: 0, passed: 0, risks: 0, notAssessed: 0 },
	checks: [],
	limitations: ["Static review only."]
});

function insertAssessment(
	db: ReturnType<typeof createTestEnv>["db"],
	options: { id: string; organizationId: string; userId: string; createdAt: number; severity?: string }
) {
	db.execute(
		"INSERT INTO assessments (id, organization_id, created_by, outcome, severity, findings_json, rule_version, created_at) VALUES (?, ?, ?, 'no_configuration_risks_detected', ?, ?, '1.0', ?)",
		options.id,
		options.organizationId,
		options.userId,
		options.severity ?? "low",
		FINDINGS,
		options.createdAt
	);
}

async function setup() {
	const test = createTestEnv();
	const owner = await seedUser(test.db, { email: "owner@example.test" });
	const analyst = await seedUser(test.db, { email: "analyst@example.test" });
	const viewer = await seedUser(test.db, { email: "viewer@example.test" });
	const otherOwner = await seedUser(test.db, { email: "other-owner@example.test" });
	const org = seedOrganization(test.db, { name: "Assessment Org" });
	const otherOrg = seedOrganization(test.db, { name: "Other Assessment Org" });
	seedMembership(test.db, org.id, owner.id, "owner");
	seedMembership(test.db, org.id, analyst.id, "analyst");
	seedMembership(test.db, org.id, viewer.id, "viewer");
	seedMembership(test.db, otherOrg.id, otherOwner.id, "owner");
	const ownerSession = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "owner-session" });
	const analystSession = await seedSession(test.db, { userId: analyst.id, organizationId: org.id, token: "analyst-session" });
	const viewerSession = await seedSession(test.db, { userId: viewer.id, organizationId: org.id, token: "viewer-session" });
	const otherOwnerSession = await seedSession(test.db, { userId: otherOwner.id, organizationId: otherOrg.id, token: "other-owner-session" });
	return { test, owner, analyst, viewer, otherOwner, org, otherOrg, ownerSession, analystSession, viewerSession, otherOwnerSession };
}

describe("assessment retention and management", () => {
	it("validates and stores organization assessment retention settings", async () => {
		const { test, org, ownerSession } = await setup();
		try {
			for (const days of [0, 3651, "30", 1.5]) {
				const invalid = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}`, {
					method: "PATCH",
					session: ownerSession,
					body: { assessmentRetentionDays: days }
				}), test.env, test.ctx as never);
				expect(invalid.status).toBe(400);
			}
			const updated = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}`, {
				method: "PATCH",
				session: ownerSession,
				body: { assessmentRetentionDays: 30 }
			}), test.env, test.ctx as never);
			expect(updated.status).toBe(200);
			const row = await updated.json() as Record<string, unknown>;
			expect(row.assessment_retention_days).toBe(30);
			expect(test.db.query<{ assessment_retention_days: number }>("SELECT assessment_retention_days FROM organizations WHERE id = ?", org.id)[0].assessment_retention_days).toBe(30);
		} finally {
			test.cleanup();
		}
	});

	it("validates and stores AI security evidence retention settings", async () => {
		const { test, org, ownerSession } = await setup();
		try {
			for (const days of [0, 3651, "30", 1.5]) {
				const invalid = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}`, {
					method: "PATCH", session: ownerSession, body: { aiSecurityRetentionDays: days }
				}), test.env, test.ctx as never);
				expect(invalid.status).toBe(400);
			}
			const updated = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}`, {
				method: "PATCH", session: ownerSession, body: { aiSecurityRetentionDays: 30 }
			}), test.env, test.ctx as never);
			expect(updated.status).toBe(200);
			expect((await updated.json() as Record<string, unknown>).ai_security_retention_days).toBe(30);
			expect(test.db.query<{ ai_security_retention_days: number }>("SELECT ai_security_retention_days FROM organizations WHERE id = ?", org.id)[0].ai_security_retention_days).toBe(30);
		} finally {
			test.cleanup();
		}
	});

	it("purges assessments older than the organization retention window on access", async () => {
		const { test, owner, org, analystSession, viewerSession } = await setup();
		try {
			const now = Math.floor(Date.now() / 1000);
			insertAssessment(test.db, { id: "old-assessment", organizationId: org.id, userId: owner.id, createdAt: now - 40 * 86400 });
			insertAssessment(test.db, { id: "new-assessment", organizationId: org.id, userId: owner.id, createdAt: now - 86400 });
			test.db.execute("UPDATE organizations SET assessment_retention_days = 30 WHERE id = ?", org.id);

			const analystList = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/assessments`, {
				session: analystSession
			}), test.env, test.ctx as never);
			expect(analystList.status).toBe(200);
			const body = await analystList.json() as { assessments: Array<{ id: string }>; total: number };
			expect(body.total).toBe(1);
			expect(body.assessments.map(item => item.id)).toEqual(["new-assessment"]);
			expect(test.db.query("SELECT COUNT(*) AS count FROM assessments WHERE organization_id = ?", org.id)[0].count).toBe(1);
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'assessment.retention_purged'", org.id)[0].count).toBe(1);
			const viewerList = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/assessments`, {
				session: viewerSession
			}), test.env, test.ctx as never);
			expect(viewerList.status).toBe(200);
		} finally {
			test.cleanup();
		}
	});

	it("enforces owner/admin delete permission, confirmation, and tenant scope", async () => {
		const { test, owner, org, ownerSession, analystSession, viewerSession, otherOwnerSession } = await setup();
		try {
			const now = Math.floor(Date.now() / 1000);
			insertAssessment(test.db, { id: "delete-target", organizationId: org.id, userId: owner.id, createdAt: now });
			insertAssessment(test.db, { id: "keep-target", organizationId: org.id, userId: owner.id, createdAt: now - 60 });
			const analystDelete = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/assessments/delete-target`, {
				method: "DELETE",
				session: analystSession,
				body: { confirm: true }
			}), test.env, test.ctx as never);
			expect(analystDelete.status).toBe(403);
			const viewerDelete = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/assessments/delete-target`, {
				method: "DELETE",
				session: viewerSession,
				body: { confirm: true }
			}), test.env, test.ctx as never);
			expect(viewerDelete.status).toBe(403);
			const crossTenant = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/assessments/delete-target`, {
				method: "DELETE",
				session: otherOwnerSession,
				body: { confirm: true }
			}), test.env, test.ctx as never);
			expect(crossTenant.status).toBe(404);
			const missingConfirm = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/assessments/delete-target`, {
				method: "DELETE",
				session: ownerSession,
				body: {}
			}), test.env, test.ctx as never);
			expect(missingConfirm.status).toBe(400);
			const deleted = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/assessments/delete-target`, {
				method: "DELETE",
				session: ownerSession,
				body: { confirm: true }
			}), test.env, test.ctx as never);
			expect(deleted.status).toBe(200);
			expect(test.db.query("SELECT COUNT(*) AS count FROM assessments WHERE id = 'delete-target'")[0].count).toBe(0);
			expect(test.db.query("SELECT COUNT(*) AS count FROM assessments WHERE id = 'keep-target'")[0].count).toBe(1);
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'assessment.deleted'", org.id)[0].count).toBe(1);
		} finally {
			test.cleanup();
		}
	});

	it("exports organization-scoped assessments and single reports", async () => {
		const { test, owner, otherOwner, org, otherOrg, viewerSession, otherOwnerSession } = await setup();
		try {
			const now = Math.floor(Date.now() / 1000);
			insertAssessment(test.db, { id: "own-assessment", organizationId: org.id, userId: owner.id, createdAt: now });
			insertAssessment(test.db, { id: "other-assessment", organizationId: otherOrg.id, userId: otherOwner.id, createdAt: now });
			const exported = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/assessments/export`, {
				session: viewerSession
			}), test.env, test.ctx as never);
			expect(exported.status).toBe(200);
			const body = await exported.json() as { organizationId: string; count: number; assessments: Array<{ id: string }> };
			expect(body.organizationId).toBe(org.id);
			expect(body.count).toBe(1);
			expect(body.assessments.map(item => item.id)).toEqual(["own-assessment"]);
			expect(JSON.stringify(body)).not.toContain("other-assessment");
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'assessments.exported'", org.id)[0].count).toBe(1);

			const report = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/assessments/own-assessment?format=json`, {
				session: viewerSession
			}), test.env, test.ctx as never);
			expect(report.status).toBe(200);
			const reportBody = await report.json() as { assessmentId: string; result: unknown };
			expect(reportBody.assessmentId).toBe("own-assessment");
			const crossTenant = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/assessments/own-assessment`, {
				session: otherOwnerSession
			}), test.env, test.ctx as never);
			expect(crossTenant.status).toBe(404);
		} finally {
			test.cleanup();
		}
	});
});

describe("audit log export", () => {
	it("exports only organization audit entries for owner/admin roles", async () => {
		const { test, org, otherOrg, ownerSession, analystSession, viewerSession, otherOwnerSession } = await setup();
		try {
			const now = Math.floor(Date.now() / 1000);
			test.db.execute(
				"INSERT INTO audit_logs (id, organization_id, actor_user_id, event_type, metadata_json, created_at) VALUES (?, ?, NULL, 'org.own.event', '{\"safe\":true}', ?)",
				"audit-own", org.id, now
			);
			test.db.execute(
				"INSERT INTO audit_logs (id, organization_id, actor_user_id, event_type, metadata_json, created_at) VALUES (?, ?, NULL, 'org.other.event', '{}', ?)",
				"audit-other", otherOrg.id, now
			);
			for (const session of [analystSession, viewerSession]) {
				const denied = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/export`, {
					session
				}), test.env, test.ctx as never);
				expect(denied.status).toBe(403);
			}
			const crossTenant = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/export`, {
				session: otherOwnerSession
			}), test.env, test.ctx as never);
			expect(crossTenant.status).toBe(404);
			const exported = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/audit-logs/export`, {
				session: ownerSession
			}), test.env, test.ctx as never);
			expect(exported.status).toBe(200);
			const body = await exported.json() as { organizationId: string; entries: Array<{ id: string }>; count: number };
			expect(body.organizationId).toBe(org.id);
			expect(body.entries.some(entry => entry.id === "audit-own")).toBe(true);
			expect(body.entries.some(entry => entry.id === "audit-other")).toBe(false);
			expect(JSON.stringify(body)).not.toContain("org.other.event");
			expect(body.count).toBe(body.entries.length);
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'audit.exported'", org.id)[0].count).toBe(1);
		} finally {
			test.cleanup();
		}
	});
});
