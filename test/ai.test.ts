import { describe, expect, it, vi } from "vitest";
import { runAiSecurityAssessment, runChatModel } from "../src/ai";
import { createTestEnv, sseStream } from "./helpers/platform";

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

const validAssessment = "{\"findings\":[{\"id\":\"AI-GATEWAY-001\",\"title\":\"Test finding\",\"severity\":\"medium\",\"confidence\":0.8,\"evidence\":\"synthetic test evidence\",\"explanation\":\"synthetic test\",\"recommendation\":\"synthetic test\"}],\"summary\":\"Synthetic gateway test response.\",\"limitations\":[\"Synthetic test only.\"]}";

describe("Cloudflare AI Gateway routing", () => {
	it("routes AI security assessments through the configured gateway with its bearer token", async () => {
		const test = createTestEnv({
			aiGatewayUrl: "https://gateway.example.test/v1/account/gateway",
			aiGatewayToken: "gateway-test-token",
			aiRun: async () => { throw new Error("Workers AI should not run when the Gateway succeeds"); }
		});
		const calls: Array<{ url: string; init?: RequestInit }> = [];
		vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
			calls.push({ url: input instanceof Request ? input.url : String(input), init });
			return new Response(JSON.stringify({ result: { response: validAssessment } }), {
				status: 200,
				headers: { "Content-Type": "application/json" }
			});
		});
		try {
			const result = await runAiSecurityAssessment(test.env, { config: { agent: { actions: { requireHumanApproval: false } } } });
			expect(result.ok).toBe(true);
			if (result.ok) expect(result.provider).toBe("ai_gateway");
			expect(calls).toHaveLength(1);
			expect(calls[0].url).toBe("https://gateway.example.test/v1/account/gateway/workers-ai/@cf/google/gemma-4-26b-a4b-it");
			expect(new Headers(calls[0].init?.headers).get("Authorization")).toBe("Bearer gateway-test-token");
			expect(test.aiCalls).toHaveLength(0);
		} finally {
			vi.unstubAllGlobals();
			test.cleanup();
		}
	});

	it("falls back to Workers AI when the configured Gateway returns an error", async () => {
		const test = createTestEnv({
			aiGatewayUrl: "https://gateway.example.test/v1/account/gateway",
			aiRun: async () => ({ response: validAssessment }) as any
		});
		vi.stubGlobal("fetch", async () => new Response("Gateway unavailable", { status: 503 }));
		try {
			const result = await runAiSecurityAssessment(test.env, { config: { agent: {} } });
			expect(result.ok).toBe(true);
			if (result.ok) expect(result.provider).toBe("workers_ai");
			expect(test.aiCalls).toHaveLength(1);
		} finally {
			vi.unstubAllGlobals();
			test.cleanup();
		}
	});

	it("uses the configured Gateway for streamed chat responses", async () => {
		const test = createTestEnv({ aiGatewayUrl: "https://gateway.example.test/v1/account/gateway" });
		const calls: string[] = [];
		vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
			calls.push(input instanceof Request ? input.url : String(input));
			return new Response(sseStream("Gateway chat response."), { status: 200 });
		});
		try {
			const result = await runChatModel(test.env, [{ role: "user", content: "Check the agent security posture." }]);
			expect(result.provider).toBe("ai_gateway");
			expect(result.stream).toBeInstanceOf(ReadableStream);
			expect(calls).toEqual(["https://gateway.example.test/v1/account/gateway/workers-ai/@cf/google/gemma-4-26b-a4b-it"]);
			expect(test.aiCalls).toHaveLength(0);
		} finally {
			vi.unstubAllGlobals();
			test.cleanup();
		}
	});

	it("falls back to Workers AI for streamed chat when Gateway is unavailable", async () => {
		const test = createTestEnv({ aiGatewayUrl: "https://gateway.example.test/v1/account/gateway" });
		vi.stubGlobal("fetch", async () => new Response("Gateway unavailable", { status: 503 }));
		try {
			const result = await runChatModel(test.env, [{ role: "user", content: "Check the agent security posture." }]);
			expect(result.provider).toBe("workers_ai");
			expect(result.stream).toBeInstanceOf(ReadableStream);
			expect(test.aiCalls).toHaveLength(1);
		} finally {
			vi.unstubAllGlobals();
			test.cleanup();
		}
	});
});
