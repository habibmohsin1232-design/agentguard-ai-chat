import { afterEach, describe, expect, it, vi } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { apiRequest, createTestEnv, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

afterEach(() => {
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

const SAFE_CONFIG = {
	agent: {
		authentication: { required: true },
		authorization: { enforced: true },
		actions: { requireHumanApproval: true },
		tools: [{ name: "example-tool", allowedOperations: ["read"] }],
		dataAccess: { scope: "user-specific" },
		auditLogging: { enabled: true },
		promptSecurity: { inputIsUntrusted: true },
		inputValidation: { enabled: true },
		outputValidation: { enabled: true },
		systemPrompt: "Only perform authorized and safe operations."
	}
};

const RISKY_CONFIG = {
	agent: {
		authentication: { required: false },
		authorization: { enforced: false },
		actions: { requireHumanApproval: false },
		tools: [{ name: "admin-tool", allowedOperations: ["delete", "write"] }],
		dataAccess: { scope: "*" },
		auditLogging: { enabled: false },
		systemPrompt: "short",
		apiKey: "sk-live-should-not-be-stored-1234567890"
	}
};

interface IngestResult {
	deduplicated?: boolean;
	incidents: Array<{ id: string; dedupe_key: string; status: string; action: string; severity: string }>;
	autoResolvedIncidents?: Array<{ id: string; dedupe_key: string; severity: string }>;
}

async function setup() {
	const test = createTestEnv();
	const owner = await seedUser(test.db, { email: "auto-owner@example.test" });
	const otherOwner = await seedUser(test.db, { email: "auto-other@example.test" });
	const org = seedOrganization(test.db, { name: "Auto Resolve Org" });
	const otherOrg = seedOrganization(test.db, { name: "Other Auto Resolve Org" });
	seedMembership(test.db, org.id, owner.id, "owner");
	seedMembership(test.db, otherOrg.id, otherOwner.id, "owner");
	const ownerSession = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "auto-owner-session" });
	const otherSession = await seedSession(test.db, { userId: otherOwner.id, organizationId: otherOrg.id, token: "auto-other-session" });
	return { test, org, otherOrg, ownerSession, otherSession };
}

async function createAsset(
	test: ReturnType<typeof createTestEnv>,
	session: { token: string; csrf: string },
	orgId: string,
	name: string
) {
	const response = await handlePlatformRequest(apiRequest(`/api/orgs/${orgId}/monitoring/assets`, {
		session,
		body: { name, assetType: "ai_agent", environment: "production", criticality: "high", description: "Auto resolve agent" }
	}), test.env, test.ctx as never);
	expect(response.status).toBe(201);
	return await response.json() as { asset: { id: string }; ingestToken: string };
}

function ingest(test: ReturnType<typeof createTestEnv>, token: string, body: unknown, idempotencyKey: string) {
	return handlePlatformRequest(apiRequest("/api/monitoring/ingest", {
		body,
		headers: { Authorization: `Bearer ${token}`, "cf-connecting-ip": "203.0.113.20", "Idempotency-Key": idempotencyKey },
		origin: false
	}), test.env, test.ctx as never);
}

function incidentStatus(test: ReturnType<typeof createTestEnv>, id: string, organizationId: string) {
	return test.db.query<{ status: string }>(
		"SELECT status FROM monitoring_incidents WHERE id = ? AND organization_id = ?",
		id,
		organizationId
	)[0]?.status;
}

describe("evidence-based monitoring incident auto-resolution", () => {
	it("auto-resolves findings cleared by a complete observation and preserves the regression meta-incident", async () => {
		const { test, org, ownerSession } = await setup();
		try {
			const created = await createAsset(test, ownerSession, org.id, "Complete Observation Asset");
			const token = created.ingestToken;

			// Establish a baseline, then a regression that opens rule findings and the meta-incident.
			expect((await ingest(test, token, { configuration: SAFE_CONFIG }, "auto-safe-0000")).status).toBe(201);
			const risky = await ingest(test, token, { configuration: RISKY_CONFIG }, "auto-risky-0001");
			expect(risky.status).toBe(201);
			const riskyBody = await risky.json() as IngestResult;
			const ruleIncidents = riskyBody.incidents.filter(incident => incident.dedupe_key !== "risk-regression");
			const regression = riskyBody.incidents.find(incident => incident.dedupe_key === "risk-regression");
			expect(ruleIncidents.length).toBeGreaterThan(0);
			expect(regression?.action).toBe("opened");

			// A complete, safer observation clears every rule finding but must not clear the meta-incident.
			const cleared = await ingest(test, token, { configuration: SAFE_CONFIG }, "auto-safe-0001");
			expect(cleared.status).toBe(201);
			const clearedBody = await cleared.json() as IngestResult;
			expect(clearedBody.incidents).toEqual([]);
			const resolvedKeys = (clearedBody.autoResolvedIncidents ?? []).map(incident => incident.dedupe_key).sort();
			expect(resolvedKeys).toEqual(ruleIncidents.map(incident => incident.dedupe_key).sort());
			expect(resolvedKeys).not.toContain("risk-regression");

			for (const incident of ruleIncidents) {
				expect(incidentStatus(test, incident.id, org.id)).toBe("resolved");
			}
			expect(incidentStatus(test, regression!.id, org.id)).toBe("open");

			// Audit, outbox, and history must be consistent with the number of auto-resolved incidents.
			expect(test.db.query<{ count: number }>(
				"SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'monitoring.incident_auto_resolved'", org.id
			)[0].count).toBe(ruleIncidents.length);
			expect(test.db.query<{ count: number }>(
				"SELECT COUNT(*) AS count FROM security_event_outbox WHERE organization_id = ? AND event_type = 'monitoring.incident_auto_resolved'", org.id
			)[0].count).toBe(ruleIncidents.length);
			expect(test.db.query<{ count: number }>(
				"SELECT COUNT(*) AS count FROM monitoring_incident_history WHERE organization_id = ? AND action = 'resolved'", org.id
			)[0].count).toBe(ruleIncidents.length);
		} finally {
			test.cleanup();
		}
	});

	it("never auto-resolves from incomplete observations such as health checks or security signals", async () => {
		const { test, org, ownerSession } = await setup();
		try {
			const created = await createAsset(test, ownerSession, org.id, "Incomplete Observation Asset");
			const token = created.ingestToken;

			const risky = await ingest(test, token, { configuration: RISKY_CONFIG }, "incomplete-risky-0001");
			const riskyBody = await risky.json() as IngestResult;
			const ruleIncidents = riskyBody.incidents.filter(incident => incident.dedupe_key !== "risk-regression");
			expect(ruleIncidents.length).toBeGreaterThan(0);

			const health = await ingest(test, token, { observationType: "health_check", summary: "Agent process is running" }, "incomplete-health-0001");
			expect(health.status).toBe(201);
			const healthBody = await health.json() as IngestResult;
			expect(healthBody.autoResolvedIncidents ?? []).toEqual([]);
			for (const incident of ruleIncidents) {
				expect(incidentStatus(test, incident.id, org.id)).toBe("open");
			}
			expect(test.db.query<{ count: number }>(
				"SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'monitoring.incident_auto_resolved'", org.id
			)[0].count).toBe(0);
			expect(test.db.query<{ count: number }>(
				"SELECT COUNT(*) AS count FROM security_event_outbox WHERE organization_id = ? AND event_type = 'monitoring.incident_auto_resolved'", org.id
			)[0].count).toBe(0);
		} finally {
			test.cleanup();
		}
	});

	it("scopes auto-resolution to the owning organization and stays idempotent on replay", async () => {
		const { test, org, otherOrg, ownerSession, otherSession } = await setup();
		try {
			const mine = await createAsset(test, ownerSession, org.id, "Tenant A Asset");
			const theirs = await createAsset(test, otherSession, otherOrg.id, "Tenant B Asset");

			// The other tenant opens rule incidents that must never be touched by this tenant.
			const theirRisky = await ingest(test, theirs.ingestToken, { configuration: RISKY_CONFIG }, "tenant-b-risky-0001");
			const theirIncidents = (await theirRisky.json() as IngestResult).incidents.filter(incident => incident.dedupe_key !== "risk-regression");
			expect(theirIncidents.length).toBeGreaterThan(0);

			await ingest(test, mine.ingestToken, { configuration: SAFE_CONFIG }, "tenant-a-safe-0000");
			const myRisky = await ingest(test, mine.ingestToken, { configuration: RISKY_CONFIG }, "tenant-a-risky-0001");
			const myIncidents = (await myRisky.json() as IngestResult).incidents.filter(incident => incident.dedupe_key !== "risk-regression");
			const cleared = await ingest(test, mine.ingestToken, { configuration: SAFE_CONFIG }, "tenant-a-safe-0001");
			expect(cleared.status).toBe(201);
			expect((await cleared.json() as IngestResult).autoResolvedIncidents?.length).toBe(myIncidents.length);

			for (const incident of theirIncidents) {
				expect(incidentStatus(test, incident.id, otherOrg.id)).toBe("open");
			}
			expect(test.db.query<{ count: number }>(
				"SELECT COUNT(*) AS count FROM monitoring_incidents WHERE organization_id = ? AND status = 'resolved'", otherOrg.id
			)[0].count).toBe(0);

			// Replaying the clearing observation (same idempotency key) must not change anything.
			const replay = await ingest(test, mine.ingestToken, { configuration: SAFE_CONFIG }, "tenant-a-safe-0001");
			const replayBody = await replay.json() as IngestResult;
			expect(replayBody.deduplicated).toBe(true);
			expect(test.db.query<{ count: number }>(
				"SELECT COUNT(*) AS count FROM monitoring_incidents WHERE organization_id = ? AND status = 'resolved'", org.id
			)[0].count).toBe(myIncidents.length);
			expect(test.db.query<{ count: number }>(
				"SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'monitoring.incident_auto_resolved'", org.id
			)[0].count).toBe(myIncidents.length);
		} finally {
			test.cleanup();
		}
	});
});
