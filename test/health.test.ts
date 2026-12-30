import { afterEach, describe, expect, it, vi } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { apiRequest, createTestEnv } from "./helpers/platform";

afterEach(() => {
	vi.restoreAllMocks();
});

describe("health endpoint", () => {
	it("reports database health without exposing configuration, bindings, or secrets", async () => {
		const test = createTestEnv({ appOrigin: null });
		test.env.EMAIL_API_KEY = "top-secret-email-key-value";
		test.env.SECURITY_ALERT_WEBHOOK_TOKEN = "top-secret-alert-token";
		test.env.SECURITY_ALERT_WEBHOOK_URL = "https://alerts.internal.test/hook";
		try {
			const response = await handlePlatformRequest(apiRequest("/api/health", { origin: false }), test.env, test.ctx as never);
			expect(response.status).toBe(200);
			expect(response.headers.get("cache-control")).toBe("no-store");
			const body = await response.json() as Record<string, unknown>;
			expect(Object.keys(body).sort()).toEqual(["database", "service", "status", "timestamp"]);
			expect(body.status).toBe("ok");
			expect(body.service).toBe("AgentGuard Global");
			expect(body.database).toBe("ok");
			expect(typeof body.timestamp).toBe("number");
			const serialized = JSON.stringify(body);
			for (const sensitive of [
				"top-secret-email-key-value",
				"top-secret-alert-token",
				"alerts.internal.test",
				"agentguard.test",
				"EMAIL_API_KEY",
				"ALERT_WEBHOOK",
				"DB",
				"AI"
			]) {
				expect(serialized).not.toContain(sensitive);
			}
		} finally {
			test.cleanup();
		}
	});

	it("returns a sanitized degraded response when the database is unavailable", async () => {
		const test = createTestEnv();
		const errorSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
		try {
			vi.spyOn(test.db, "prepare").mockImplementation(() => {
				throw new Error("database failure with secret detail");
			});
			const response = await handlePlatformRequest(apiRequest("/api/health", { origin: false }), test.env, test.ctx as never);
			expect(response.status).toBe(503);
			const body = await response.json() as Record<string, unknown>;
			expect(body).toEqual({
				status: "degraded",
				service: "AgentGuard Global",
				database: "unavailable",
				timestamp: expect.any(Number)
			});
			const logged = errorSpy.mock.calls.flat().join(" ");
			expect(logged).toContain("internal_error");
			expect(logged).not.toContain("database failure with secret detail");
		} finally {
			errorSpy.mockRestore();
			test.cleanup();
		}
	});

	it("rejects non-GET methods", async () => {
		const test = createTestEnv();
		try {
			const response = await handlePlatformRequest(apiRequest("/api/health", {
				method: "POST",
				body: {}
			}), test.env, test.ctx as never);
			expect(response.status).toBe(405);
		} finally {
			test.cleanup();
		}
	});
});
