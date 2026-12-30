import { describe, expect, it } from "vitest";
import { runAiSecurityAssessment } from "../src/ai";
import { createTestEnv } from "./helpers/platform";

describe("AI security assessment", () => {
	it("returns validated AI findings separated from deterministic checks", async () => {
		const valid = JSON.stringify({
			findings: [
				{
					id: "AI-001",
					title: "Missing approval control",
					severity: "high",
					confidence: 0.9,
					evidence: "agent.actions.requireHumanApproval: false",
					explanation: "Sensitive actions can run without human approval.",
					recommendation: "Require human approval for sensitive actions."
				}
			],
			summary: "One AI finding.",
			limitations: ["Advisory only."]
		});
		const test = createTestEnv({ aiRun: async () => ({ response: valid }) as any });
		const result = await runAiSecurityAssessment(test.env, { config: { agent: { actions: { requireHumanApproval: false } } } });
		expect(result.ok).toBe(true);
		if (result.ok) {
			expect(result.findings).toHaveLength(1);
			expect(result.findings[0].source).toBe("ai");
			expect(result.findings[0].confidence).toBe(0.9);
			expect(result.summary).toBe("One AI finding.");
		}
		test.cleanup();
	});

	it("rejects invalid AI responses", async () => {
		const test = createTestEnv({ aiRun: async () => ({ response: "not-json" }) as any });
		const result = await runAiSecurityAssessment(test.env, { config: { agent: {} } });
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe("invalid_response");
		test.cleanup();
	});

	it("rejects AI responses that omit evidence", async () => {
		const invalid = JSON.stringify({
			findings: [{ id: "AI-002", title: "Risk", severity: "high", confidence: 0.5, evidence: "", explanation: "x", recommendation: "y" }],
			summary: "bad",
			limitations: []
		});
		const test = createTestEnv({ aiRun: async () => ({ response: invalid }) as any });
		const result = await runAiSecurityAssessment(test.env, { config: { agent: {} } });
		expect(result.ok).toBe(true);
		if (result.ok) expect(result.findings).toHaveLength(0);
		test.cleanup();
	});

	it("handles unavailable models", async () => {
		const test = createTestEnv({ aiRun: async () => { throw new Error("model not found"); } });
		const result = await runAiSecurityAssessment(test.env, { config: { agent: {} } });
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe("unavailable");
		test.cleanup();
	});

	it("handles model timeouts", async () => {
		const test = createTestEnv({ aiRun: async () => new Promise(resolve => setTimeout(() => resolve({ response: "{}" } as any), 100)) });
		const result = await runAiSecurityAssessment(test.env, { config: { agent: {} } }, { timeoutMs: 1 });
		expect(result.ok).toBe(false);
		if (!result.ok) expect(result.code).toBe("timeout");
		test.cleanup();
	});
});