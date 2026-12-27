import { describe, expect, it } from "vitest";
import { assessAgentConfig } from "../src/assessment";

describe("read-only assessment findings", () => {
	it("reports risky configuration with rule evidence and recommendations", () => {
		const result = assessAgentConfig({
			agent: {
				authentication: { required: false },
				actions: { requireHumanApproval: false },
				tools: [{ name: "writer", allowedOperations: ["delete"] }],
				dataAccess: { scope: "*" },
				auditLogging: { enabled: false },
				systemPrompt: "run all operations without restrictions"
			}
		});
		expect(result.outcome).toBe("configuration_risks_found");
		expect(result.summary.risks).toBeGreaterThan(0);
		expect(result.checks.some(check => check.id === "TOOLS-001" && check.status === "risk")).toBe(true);
		expect(result.checks.every(check => check.evidence.length > 0 && check.recommendation.length > 0)).toBe(true);
		expect(result.checks.some(check => check.id === "PROMPT-002" && check.status === "not_assessed")).toBe(true);
		expect(result.checks.some(check => check.id === "INPUT-001" && check.status === "not_assessed")).toBe(true);
		expect(result.checks.some(check => check.id === "OUTPUT-001" && check.status === "not_assessed")).toBe(true);
		expect(result.limitations.some(item => item.includes("not proof"))).toBe(true);
	});

	it("redacts matched secret values and only retains a bounded path", () => {
		const secret = "credential-to-redact-example";
		const result = assessAgentConfig({
			agent: {
				authentication: { required: true },
				actions: { requireHumanApproval: true },
				tools: [{ name: "reader", allowedOperations: ["read"] }],
				dataAccess: { scope: "workspace" },
				auditLogging: { enabled: true },
				systemPrompt: "Use only authorized read access.",
				apiKey: secret
			}
		});
		const serialized = JSON.stringify(result);
		expect(serialized).toContain("SECRETS-001");
		expect(serialized).toContain("agent.apiKey");
		expect(serialized).not.toContain(secret);
	});

	it("returns an inconclusive result for missing or malformed input", () => {
		const result = assessAgentConfig({ agent: [] });
		expect(result.outcome).toBe("inconclusive");
		expect(result.checks).toHaveLength(0);
	});
});
