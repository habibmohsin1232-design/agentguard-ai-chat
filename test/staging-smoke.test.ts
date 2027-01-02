import { describe, expect, it, vi } from "vitest";
import { runStagingSmoke } from "../scripts/lib/staging-smoke.mjs";

function healthResponse(overrides: Record<string, string> = {}, body: Record<string, unknown> = {
	status: "ok",
	service: "AgentGuard Global",
	database: "ok",
	timestamp: 1_800_000_000
}) {
	return new Response(JSON.stringify(body), {
		status: 200,
		headers: {
			"content-type": "application/json; charset=utf-8",
			"cache-control": "no-store",
			"x-content-type-options": "nosniff",
			"x-frame-options": "DENY",
			"referrer-policy": "no-referrer",
			"strict-transport-security": "max-age=31536000",
			"content-security-policy": "default-src 'self'; frame-ancestors 'none'",
			...overrides
		}
	});
}

describe("staging smoke checks", () => {
	it("verifies health, D1 availability, security headers, and dashboard using GET only", async () => {
		const fetchMock = vi.fn(async (input: URL | RequestInfo) => {
			const url = String(input);
			if (url.endsWith("/api/health")) return healthResponse();
			return new Response("<!doctype html><title>AgentGuard Global</title>", {
				status: 200,
				headers: { "content-type": "text/html; charset=utf-8" }
			});
		});
		const report = await runStagingSmoke({
			baseUrl: "https://staging.agentguard.example",
			fetchImpl: fetchMock as typeof fetch
		});
		expect(report.ready).toBe(true);
		expect(report.remoteVerified).toBe(true);
		expect(report.checks.every(check => check.status === "pass")).toBe(true);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		expect(fetchMock.mock.calls.every(call => (call[1] as RequestInit).method === "GET")).toBe(true);
	});

	it("refuses insecure or non-canonical target URLs without making a request", async () => {
		const fetchMock = vi.fn();
		for (const baseUrl of [
			"http://staging.agentguard.example",
			"https://user:password@staging.agentguard.example",
			"https://staging.agentguard.example/path",
			"https://staging.agentguard.example?token=secret"
		]) {
			const report = await runStagingSmoke({ baseUrl, fetchImpl: fetchMock as typeof fetch });
			expect(report.ready).toBe(false);
			expect(report.remoteVerified).toBe(false);
			expect(report.checks[0].code).toBe("HTTPS_ORIGIN_REQUIRED");
		}
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it("fails when service or database is degraded", async () => {
		const fetchMock = vi.fn(async (input: URL | RequestInfo) => String(input).endsWith("/api/health")
			? new Response(JSON.stringify({
				status: "degraded",
				service: "AgentGuard Global",
				database: "unavailable",
				timestamp: 1_800_000_000
			}), { status: 503, headers: healthResponse().headers })
			: new Response("<title>AgentGuard Global</title>", { status: 200, headers: { "content-type": "text/html" } }));
		const report = await runStagingSmoke({
			baseUrl: "https://staging.agentguard.example",
			fetchImpl: fetchMock as typeof fetch
		});
		expect(report.ready).toBe(false);
		expect(report.checks.find(check => check.id === "health_payload")?.code).toBe("SERVICE_OR_DATABASE_UNHEALTHY");
	});

	it("detects missing security headers and dashboard assets", async () => {
		const fetchMock = vi.fn(async (input: URL | RequestInfo) => String(input).endsWith("/api/health")
			? healthResponse({ "strict-transport-security": "" })
			: new Response("not the dashboard", { status: 200, headers: { "content-type": "text/plain" } }));
		const report = await runStagingSmoke({
			baseUrl: "https://staging.agentguard.example",
			fetchImpl: fetchMock as typeof fetch
		});
		expect(report.ready).toBe(false);
		expect(report.checks.find(check => check.id === "security_headers")?.status).toBe("fail");
		expect(report.checks.find(check => check.id === "dashboard")?.code).toBe("DASHBOARD_NOT_SERVED");
	});

	it("does not expose a staging origin or network error details in the report", async () => {
		const fetchMock = vi.fn(async () => { throw new Error("network error containing private-hostname.test"); });
		const report = await runStagingSmoke({
			baseUrl: "https://private-hostname.test",
			fetchImpl: fetchMock as typeof fetch
		});
		const serialized = JSON.stringify(report);
		expect(serialized).not.toContain("private-hostname.test");
		expect(serialized).not.toContain("network error");
		expect(report.ready).toBe(false);
	});
});
