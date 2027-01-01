import { describe, expect, it } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { runScheduledContractExpiry } from "../src/contracts";
import { apiRequest, createTestEnv, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

function seedContract(
	test: ReturnType<typeof createTestEnv>,
	organizationId: string,
	options: { contractReference?: string; status?: string; effectiveFrom: number; effectiveUntil: number | null }
) {
	const now = Math.floor(Date.now() / 1000);
	test.db.execute(
		"INSERT INTO organization_contracts (organization_id, contract_reference, plan_code, status, seat_limit, asset_limit, assessment_monthly_limit, observation_monthly_limit, billing_notes, effective_from, effective_until, created_at, updated_at) " +
		"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		organizationId,
		options.contractReference ?? "ENT-EXP-001",
		"enterprise_standard",
		options.status ?? "active",
		100,
		100,
		1000,
		1000,
		"",
		options.effectiveFrom,
		options.effectiveUntil,
		now,
		now
	);
}

function outboxCount(test: ReturnType<typeof createTestEnv>, organizationId: string, eventType: string) {
	return test.db.query<{ count: number }>(
		"SELECT COUNT(*) AS count FROM security_event_outbox WHERE organization_id = ? AND event_type = ?",
		organizationId,
		eventType
	)[0].count;
}

function auditCount(test: ReturnType<typeof createTestEnv>, organizationId: string, eventType: string) {
	return test.db.query<{ count: number }>(
		"SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = ?",
		organizationId,
		eventType
	)[0].count;
}

describe("scheduled enterprise contract expiration", () => {
	it("expires only active past-due contracts with consistent audit and outbox events, and is idempotent", async () => {
		const test = createTestEnv();
		const org = seedOrganization(test.db, { name: "Expiry Org" });
		const otherOrg = seedOrganization(test.db, { name: "Other Expiry Org" });
		const now = Math.floor(Date.now() / 1000);
		seedContract(test, org.id, { effectiveFrom: now - 100000, effectiveUntil: now - 10 });
		seedContract(test, otherOrg.id, { effectiveFrom: now - 100000, effectiveUntil: now + 100000 });
		try {
			const first = await runScheduledContractExpiry(test.env, now);
			expect(first.expired).toBe(1);
			expect(first.failed).toBe(0);

			expect(test.db.query<{ status: string }>("SELECT status FROM organization_contracts WHERE organization_id = ?", org.id)[0].status).toBe("expired");
			expect(test.db.query<{ status: string }>("SELECT status FROM organization_contracts WHERE organization_id = ?", otherOrg.id)[0].status).toBe("active");

			expect(auditCount(test, org.id, "contract.expired")).toBe(1);
			expect(outboxCount(test, org.id, "contract.expired")).toBe(1);
			expect(auditCount(test, otherOrg.id, "contract.expired")).toBe(0);

			// Audit and outbox rows are written from the same event id.
			const auditId = test.db.query<{ id: string }>(
				"SELECT id FROM audit_logs WHERE organization_id = ? AND event_type = 'contract.expired'", org.id
			)[0].id;
			const outboxId = test.db.query<{ id: string }>(
				"SELECT id FROM security_event_outbox WHERE organization_id = ? AND event_type = 'contract.expired'", org.id
			)[0].id;
			expect(outboxId).toBe(auditId);

			// A repeated run must not expire or emit anything again.
			const second = await runScheduledContractExpiry(test.env, now);
			expect(second.expired).toBe(0);
			expect(auditCount(test, org.id, "contract.expired")).toBe(1);
			expect(outboxCount(test, org.id, "contract.expired")).toBe(1);
		} finally {
			test.cleanup();
		}
	});

	it("leaves perpetual, future-dated, and suspended contracts untouched", async () => {
		const test = createTestEnv();
		const perpetualOrg = seedOrganization(test.db, { name: "Perpetual Org" });
		const futureOrg = seedOrganization(test.db, { name: "Future Org" });
		const suspendedOrg = seedOrganization(test.db, { name: "Suspended Org" });
		const now = Math.floor(Date.now() / 1000);
		seedContract(test, perpetualOrg.id, { effectiveFrom: now - 100000, effectiveUntil: null });
		seedContract(test, futureOrg.id, { effectiveFrom: now - 100000, effectiveUntil: now + 100000 });
		seedContract(test, suspendedOrg.id, { effectiveFrom: now - 100000, effectiveUntil: now - 10, status: "suspended" });
		try {
			const summary = await runScheduledContractExpiry(test.env, now);
			expect(summary.expired).toBe(0);
			expect(summary.failed).toBe(0);
			expect(test.db.query<{ status: string }>("SELECT status FROM organization_contracts WHERE organization_id = ?", perpetualOrg.id)[0].status).toBe("active");
			expect(test.db.query<{ status: string }>("SELECT status FROM organization_contracts WHERE organization_id = ?", futureOrg.id)[0].status).toBe("active");
			expect(test.db.query<{ status: string }>("SELECT status FROM organization_contracts WHERE organization_id = ?", suspendedOrg.id)[0].status).toBe("suspended");
			expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM audit_logs WHERE event_type = 'contract.expired'")[0].count).toBe(0);
			expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM security_event_outbox WHERE event_type = 'contract.expired'")[0].count).toBe(0);
		} finally {
			test.cleanup();
		}
	});

	it("records consistent audit and outbox events for contract security changes", async () => {
		const test = createTestEnv();
		const owner = await seedUser(test.db, { email: "expiry-owner@example.test" });
		const org = seedOrganization(test.db, { name: "Configure Expiry Org" });
		seedMembership(test.db, org.id, owner.id, "owner");
		const session = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "expiry-owner-session" });
		test.db.execute("UPDATE sessions SET step_up_at = ? WHERE id = ?", Math.floor(Date.now() / 1000), session.sessionId);
		const body = {
			contractReference: "ENT-CFG-001",
			planCode: "enterprise_standard",
			status: "active",
			seatLimit: 10,
			assetLimit: 10,
			assessmentMonthlyLimit: 100,
			observationMonthlyLimit: 100,
			billingNotes: ""
		};
		try {
			const created = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/contract`, { method: "PUT", session, body }), test.env, test.ctx as never);
			expect(created.status).toBe(200);
			expect(auditCount(test, org.id, "contract.created")).toBe(1);
			expect(outboxCount(test, org.id, "contract.created")).toBe(1);

			const updated = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/contract`, { method: "PUT", session, body: { ...body, seatLimit: 20 } }), test.env, test.ctx as never);
			expect(updated.status).toBe(200);
			expect(auditCount(test, org.id, "contract.updated")).toBe(1);
			expect(outboxCount(test, org.id, "contract.updated")).toBe(1);
		} finally {
			test.cleanup();
		}
	});
});
