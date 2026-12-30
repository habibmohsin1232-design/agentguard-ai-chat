import { describe, expect, it } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { apiRequest, createTestEnv, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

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

const AI_JSON = JSON.stringify({
	findings: [
		{
			id: "AI-TEST-001",
			title: "AI advisory risk",
			severity: "medium",
			confidence: 0.8,
			evidence: "agent.tools[0].allowedOperations includes write",
			explanation: "Advisory only.",
			recommendation: "Restrict tool operations."
		}
	],
	summary: "One AI finding.",
	limitations: ["Advisory only."]
});

async function setup() {
	const test = createTestEnv({ aiRun: async () => ({ response: AI_JSON }) as any });
	const owner = await seedUser(test.db, { email: "ai-owner@example.test" });
	const admin = await seedUser(test.db, { email: "ai-admin@example.test" });
	const org = seedOrganization(test.db, { name: "AI Org" });
	seedMembership(test.db, org.id, owner.id, "owner");
	seedMembership(test.db, org.id, admin.id, "admin");
	const ownerSession = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "ai-owner-session" });
	const adminSession = await seedSession(test.db, { userId: admin.id, organizationId: org.id, token: "ai-admin-session" });
	return { test, owner, admin, org, ownerSession, adminSession };
}

describe("AI integration", () => {
	it("keeps AI findings separate from deterministic assessment results", async () => {
		const { test, org, adminSession } = await setup();
		try {
			const response = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/assessments`, {
				session: adminSession,
				body: { config: SAFE_CONFIG }
			}), test.env, test.ctx as never);
			expect(response.status).toBe(201);
			const body = await response.json() as { result: { checks: unknown[] }; ai: { ok: boolean; findings: Array<{ source: string }> } };
			expect(Array.isArray(body.result.checks)).toBe(true);
			expect(body.ai.ok).toBe(true);
			expect(body.ai.findings[0].source).toBe("ai");
		} finally {
			test.cleanup();
		}
	});

	it("creates an AI monitoring incident separately from deterministic findings", async () => {
		const { test, org, ownerSession, adminSession } = await setup();
		try {
			const assetResponse = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/assets`, {
				session: ownerSession,
				body: { name: "AI Agent", assetType: "ai_agent", environment: "production", criticality: "high" }
			}), test.env, test.ctx as never);
			expect(assetResponse.status).toBe(201);
			const asset = await assetResponse.json() as { ingestToken: string; ingestEndpoint: string };

			const ingest = await handlePlatformRequest(apiRequest(asset.ingestEndpoint, {
				body: { configuration: SAFE_CONFIG, summary: "AI observation" },
				headers: { Authorization: `Bearer ${asset.ingestToken}`, "Idempotency-Key": "ai-obs-001", "cf-connecting-ip": "203.0.113.50" },
				origin: false
			}), test.env, test.ctx as never);
			expect(ingest.status).toBe(201);
			const body = await ingest.json() as { ai: { ok: boolean; findings: unknown[] }; incidents: Array<{ dedupe_key: string }> };
			expect(body.ai.ok).toBe(true);
			expect(body.incidents.some((incident) => incident.dedupe_key.startsWith("ai:"))).toBe(true);
		} finally {
			test.cleanup();
		}
	});
});