import { afterEach, describe, expect, it, vi } from "vitest";
import { buildSecurityAlert, configuredAlertWebhook, dispatchSecurityAlert, isAlertableEvent } from "../src/alerts";
import { handlePlatformRequest } from "../src/platform";
import { DEFAULT_PASSWORD, apiRequest, createTestEnv, flushContext, seedMembership, seedOrganization, seedUser } from "./helpers/platform";

afterEach(() => {
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

describe("security alert filtering and adapter configuration", () => {
	it("builds payloads only for allowlisted events with static summaries", () => {
		expect(isAlertableEvent("auth.login_failed")).toBe(true);
		expect(isAlertableEvent("organization.deleted")).toBe(true);
		expect(isAlertableEvent("assessment.created")).toBe(false);
		expect(isAlertableEvent("organization.updated")).toBe(false);
		expect(buildSecurityAlert("assessment.created")).toBeNull();
		const alert = buildSecurityAlert("auth.login_failed", 1_800_000_000);
		expect(alert).toEqual({
			event: "auth.login_failed",
			severity: "warning",
			summary: "A login attempt failed for an existing account.",
			occurredAt: 1_800_000_000
		});
		expect(Object.keys(alert ?? {}).sort()).toEqual(["event", "occurredAt", "severity", "summary"]);
	});

	it("accepts only HTTPS or loopback webhook destinations without credentials", () => {
		expect(configuredAlertWebhook("https://alerts.example.test/hook")).toBe("https://alerts.example.test/hook");
		expect(configuredAlertWebhook("http://localhost:9000/alert")).toBe("http://localhost:9000/alert");
		expect(configuredAlertWebhook("http://127.0.0.1:9000/alert")).toBe("http://127.0.0.1:9000/alert");
		expect(configuredAlertWebhook("http://alerts.example.test/hook")).toBeNull();
		expect(configuredAlertWebhook("https://user:pass@alerts.example.test/hook")).toBeNull();
		expect(configuredAlertWebhook("https://alerts.example.test/hook#fragment")).toBeNull();
		expect(configuredAlertWebhook("")).toBeNull();
		expect(configuredAlertWebhook(undefined)).toBeNull();
	});

	it("never calls fetch or claims delivery when no provider is configured", async () => {
		const test = createTestEnv();
		const fetchMock = vi.fn();
		vi.stubGlobal("fetch", fetchMock);
		const infoSpy = vi.spyOn(console, "info").mockImplementation(() => undefined);
		try {
			const result = await dispatchSecurityAlert(test.env, test.ctx as never, "organization.deleted");
			expect(result).toEqual({ alertable: true, configured: false, queued: false, delivered: false });
			expect(fetchMock).not.toHaveBeenCalled();
			const logged = infoSpy.mock.calls.flat().join(" ");
			expect(logged).toContain("security_alert_skipped");
			expect(logged).toContain("provider_not_configured");
			expect(logged).not.toContain("delivered");
		} finally {
			test.cleanup();
		}
	});

	it("treats an invalid provider URL as not configured", async () => {
		const test = createTestEnv({ alertWebhookUrl: "http://alerts.example.test/hook" });
		const fetchMock = vi.fn();
		vi.stubGlobal("fetch", fetchMock);
		const infoSpy = vi.spyOn(console, "info").mockImplementation(() => undefined);
		try {
			const result = await dispatchSecurityAlert(test.env, test.ctx as never, "auth.login_failed");
			expect(result.configured).toBe(false);
			expect(result.delivered).toBe(false);
			expect(fetchMock).not.toHaveBeenCalled();
			expect(infoSpy.mock.calls.flat().join(" ")).toContain("invalid_provider_configuration");
		} finally {
			test.cleanup();
		}
	});

	it("delivers a sanitized payload to a configured webhook adapter", async () => {
		const test = createTestEnv({
			alertWebhookUrl: "https://alerts.example.test/hook",
			alertWebhookToken: "webhook-secret-token"
		});
		const fetchMock = vi.fn(async () => new Response("{}", { status: 204 }));
		vi.stubGlobal("fetch", fetchMock);
		try {
			const result = await dispatchSecurityAlert(test.env, test.ctx as never, "organization.ownership_transferred");
			expect(result).toEqual({ alertable: true, configured: true, queued: true, delivered: null });
			await flushContext(test.ctx);
			expect(fetchMock).toHaveBeenCalledTimes(1);
			const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
			expect(url).toBe("https://alerts.example.test/hook");
			expect(init.method).toBe("POST");
			expect(init.redirect).toBe("error");
			expect(init.headers).toEqual({
				"Content-Type": "application/json",
				Authorization: "Bearer webhook-secret-token"
			});
			const payload = JSON.parse(String(init.body)) as Record<string, unknown>;
			expect(Object.keys(payload).sort()).toEqual(["event", "occurredAt", "severity", "summary"]);
			expect(payload.event).toBe("organization.ownership_transferred");
			expect(payload.severity).toBe("warning");
			expect(payload.summary).toBe("Organization ownership was transferred.");
			expect(JSON.stringify(payload)).not.toContain("webhook-secret-token");
		} finally {
			test.cleanup();
		}
	});

	it("handles provider failures without throwing or logging secrets", async () => {
		const test = createTestEnv({
			alertWebhookUrl: "https://alerts.example.test/hook",
			alertWebhookToken: "webhook-secret-token"
		});
		const fetchMock = vi.fn(async () => {
			throw new Error("provider unreachable with webhook-secret-token");
		});
		vi.stubGlobal("fetch", fetchMock);
		const errorSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
		try {
			const result = await dispatchSecurityAlert(test.env, undefined, "account.deleted");
			expect(result).toEqual({ alertable: true, configured: true, queued: false, delivered: false });
			const logged = errorSpy.mock.calls.flat().join(" ");
			expect(logged).toContain("security_alert_delivery_failed");
			expect(logged).not.toContain("webhook-secret-token");
			expect(logged).not.toContain("provider unreachable");
			expect(logged).not.toContain("alerts.example.test");
		} finally {
			test.cleanup();
		}
	});
});

describe("security alert integration with platform events", () => {
	it("emits a sanitized failed-login alert only for an existing account when configured", async () => {
		const test = createTestEnv({ alertWebhookUrl: "https://alerts.example.test/hook" });
		const user = await seedUser(test.db, { email: "alert-person@example.test" });
		const org = seedOrganization(test.db, { name: "Alert Org" });
		seedMembership(test.db, org.id, user.id, "owner");
		const fetchMock = vi.fn(async () => new Response("{}", { status: 200 }));
		vi.stubGlobal("fetch", fetchMock);
		try {
			const response = await handlePlatformRequest(apiRequest("/api/login", {
				body: { email: user.email, password: "definitely-wrong-password" }
			}), test.env, test.ctx as never);
			expect(response.status).toBe(401);
			await flushContext(test.ctx);
			expect(fetchMock).toHaveBeenCalledTimes(1);
			const [, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
			const payload = JSON.parse(String(init.body)) as Record<string, unknown>;
			expect(payload.event).toBe("auth.login_failed");
			const serialized = JSON.stringify(payload);
			expect(serialized).not.toContain(user.email);
			expect(serialized).not.toContain("definitely-wrong-password");
			expect(serialized).not.toContain(user.id);
			expect(serialized).not.toContain(org.id);
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'auth.login_failed'", org.id)[0].count).toBe(1);
		} finally {
			test.cleanup();
		}
	});

	it("does not alert on successful login and does not fail requests when no provider is configured", async () => {
		const test = createTestEnv();
		const user = await seedUser(test.db, { email: "calm@example.test" });
		const fetchMock = vi.fn();
		vi.stubGlobal("fetch", fetchMock);
		const infoSpy = vi.spyOn(console, "info").mockImplementation(() => undefined);
		try {
			const success = await handlePlatformRequest(apiRequest("/api/login", {
				body: { email: user.email, password: DEFAULT_PASSWORD }
			}), test.env, test.ctx as never);
			expect(success.status).toBe(200);
			await flushContext(test.ctx);
			expect(fetchMock).not.toHaveBeenCalled();

			const failed = await handlePlatformRequest(apiRequest("/api/login", {
				body: { email: user.email, password: "wrong-password-123456" }
			}), test.env, test.ctx as never);
			expect(failed.status).toBe(401);
			await flushContext(test.ctx);
			expect(fetchMock).not.toHaveBeenCalled();
			expect(infoSpy.mock.calls.flat().join(" ")).toContain("security_alert_skipped");
		} finally {
			test.cleanup();
		}
	});

	it("does not emit alerts for unknown login emails", async () => {
		const test = createTestEnv({ alertWebhookUrl: "https://alerts.example.test/hook" });
		const fetchMock = vi.fn(async () => new Response("{}", { status: 200 }));
		vi.stubGlobal("fetch", fetchMock);
		try {
			const response = await handlePlatformRequest(apiRequest("/api/login", {
				body: { email: "missing@example.test", password: "wrong-password-123456" }
			}), test.env, test.ctx as never);
			expect(response.status).toBe(401);
			await flushContext(test.ctx);
			expect(fetchMock).not.toHaveBeenCalled();
		} finally {
			test.cleanup();
		}
	});
});

