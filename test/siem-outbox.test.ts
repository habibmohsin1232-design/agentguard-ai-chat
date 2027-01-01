import { afterEach, describe, expect, it, vi } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { buildSiemEvent, configuredSiemWebhook, deliverSiemWebhook, redactSecrets } from "../src/siem";
import { recordAuditEvent } from "../src/audit";
import { processSecurityOutbox, shouldQueueSecurityEvent } from "../src/outbox";
import { hmacSha256Hex } from "../src/security";
import { DEFAULT_PASSWORD, apiRequest, createTestEnv, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

afterEach(() => {
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

const SIEM_URL = "https://siem.example.test/events";
const SIEM_SECRET = "siem-signing-secret-1234567890";

async function setup() {
	const test = createTestEnv();
	const owner = await seedUser(test.db, { email: "siem-owner@example.test" });
	const analyst = await seedUser(test.db, { email: "siem-analyst@example.test" });
	const otherOwner = await seedUser(test.db, { email: "siem-other@example.test" });
	const org = seedOrganization(test.db, { name: "SIEM Org" });
	const otherOrg = seedOrganization(test.db, { name: "Other SIEM Org" });
	seedMembership(test.db, org.id, owner.id, "owner");
	seedMembership(test.db, org.id, analyst.id, "analyst");
	seedMembership(test.db, otherOrg.id, otherOwner.id, "owner");
	const ownerSession = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "siem-owner-session" });
	const analystSession = await seedSession(test.db, { userId: analyst.id, organizationId: org.id, token: "siem-analyst-session" });
	const otherSession = await seedSession(test.db, { userId: otherOwner.id, organizationId: otherOrg.id, token: "siem-other-session" });
	return { test, owner, analyst, org, otherOrg, ownerSession, analystSession, otherSession };
}

describe("SIEM URL safety, redirects, signatures, and redaction", () => {
	it("rejects unsafe webhook URLs and redacts secrets from payloads", () => {
		expect(configuredSiemWebhook(SIEM_URL)).toBe(SIEM_URL);
		for (const unsafe of [
			"http://siem.example.test/events",
			"https://localhost/events",
			"https://foo.localhost/events",
			"https://siem.local/events",
			"https://siem.internal/events",
			"https://siem.home.arpa/events",
			"https://127.0.0.1/events",
			"https://10.1.2.3/events",
			"https://172.16.0.9/events",
			"https://172.31.255.1/events",
			"https://192.168.0.1/events",
			"https://169.254.169.254/latest/meta-data",
			"https://100.64.0.1/events",
			"https://0.0.0.0/events",
			"https://224.0.0.1/events",
			"https://[::1]/events",
			"https://[::]/events",
			"https://[fc00::1]/events",
			"https://[fe80::1]/events",
			"https://user:pass@siem.example.test/events",
			"https://siem.example.test/events?token=abc",
			"https://siem.example.test/events#fragment",
			"https://siem.example.test:8443/events",
			"https://siem.example.test./events",
			"not a url",
			"",
			null,
			123
		]) {
			expect(configuredSiemWebhook(unsafe)).toBeNull();
		}

		const redacted = redactSecrets({
			event: "auth.login",
			password: "plain-password-value",
			token: "plain-token-value",
			nested: {
				apiKey: "key-value",
				authorization: "Bearer abcdefghijklmnop",
				clientSecret: "client-secret-value",
				cookie: "session-cookie",
				sessionId: "session-value",
				credential: "cred-value",
				safe: "agk_prefix_abcdefghijklmnop and Bearer abcdefghijklmnop and ags_prefix_abcdefghijklmnop and agw_prefix_abcdefghijklmnop",
				list: [{ password: "nested-password" }, "Bearer zyxwvutsrqponmlkj"]
			}
		});
		const serialized = JSON.stringify(redacted);
		for (const secret of ["plain-password-value", "plain-token-value", "key-value", "client-secret-value", "session-cookie", "session-value", "cred-value", "nested-password", "abcdefghijklmnop", "zyxwvutsrqponmlkj"]) {
			expect(serialized).not.toContain(secret);
		}
		expect(serialized).toContain("[REDACTED]");
		expect(serialized).toContain("auth.login");
		expect(shouldQueueSecurityEvent("monitoring.incident_opened")).toBe(true);
		expect(shouldQueueSecurityEvent("organization.created")).toBe(true);
		expect(shouldQueueSecurityEvent("assessment.created")).toBe(false);
	});

	it("preserves the monitoring incident severity in SIEM events", async () => {
		for (const severity of ["high", "medium", "low"] as const) {
			const event = buildSiemEvent({
				id: `evt-${severity}`,
				organization_id: "org-1",
				event_type: "monitoring.incident_opened",
				created_at: 1_800_000_000,
				audit_metadata_json: JSON.stringify({ incident_id: "inc-1", severity })
			});
			expect(event.severity).toBe(severity);
		}
		expect(buildSiemEvent({
			id: "evt-fallback",
			organization_id: "org-1",
			event_type: "monitoring.observation_ingested",
			created_at: 1_800_000_000
		}).severity).toBe("info");

		const { test, org, ownerSession } = await setup();
		const fetchMock = vi.fn(async () => new Response(null, { status: 204 }));
		vi.stubGlobal("fetch", fetchMock);
		try {
			const configured = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/siem`, {
				session: ownerSession,
				method: "PUT",
				body: { url: SIEM_URL, secret: SIEM_SECRET, subscribedEvents: ["monitoring.incident_opened"], enabled: true }
			}), test.env, test.ctx as never);
			expect(configured.status).toBe(200);
			test.db.execute("DELETE FROM security_event_outbox WHERE organization_id = ?", org.id);
			await recordAuditEvent(test.env, org.id, null, "monitoring.incident_opened", { incident_id: "inc-high", asset_id: "asset-1", severity: "high" });
			const outboxRow = test.db.query<{ created_at: number }>("SELECT created_at FROM security_event_outbox WHERE organization_id = ? AND event_type = 'monitoring.incident_opened'", org.id)[0];
			const summary = await processSecurityOutbox(test.env, { now: outboxRow.created_at, limit: 20 });
			expect(summary).toMatchObject({ processed: 1, delivered: 1 });
			const [, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
			const payload = JSON.parse(String(init.body)) as Record<string, unknown>;
			expect(payload).toMatchObject({ event: "monitoring.incident_opened", organizationId: org.id, severity: "high" });
		} finally {
			test.cleanup();
		}
	});

	it("delivers signed HTTPS webhooks with redirects disabled and reports delivery errors", async () => {
		const { test, org, ownerSession, analystSession, otherSession } = await setup();
		try {
			const call = (session: { token: string; csrf: string }, path: string, body?: unknown, method?: string) =>
				handlePlatformRequest(apiRequest(path, { session, method, body }), test.env, test.ctx as never);
			const captures: Array<{ url: string; init: RequestInit }> = [];
			let mode: "ok" | "fail" = "ok";
			const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				captures.push({ url: String(input), init: init ?? {} });
				if (mode === "fail") return new Response("failure", { status: 500 });
				return new Response(null, { status: 204 });
			});
			vi.stubGlobal("fetch", fetchMock);

			expect((await call(analystSession, `/api/orgs/${org.id}/siem`, { url: SIEM_URL, secret: SIEM_SECRET }, "PUT")).status).toBe(403);
			expect((await call(otherSession, `/api/orgs/${org.id}/siem`, { url: SIEM_URL, secret: SIEM_SECRET }, "PUT")).status).toBe(404);
			expect((await call(ownerSession, `/api/orgs/${org.id}/siem`, { url: "http://siem.example.test/events", secret: SIEM_SECRET }, "PUT")).status).toBe(400);
			expect((await call(ownerSession, `/api/orgs/${org.id}/siem`, { url: "https://192.168.1.10/events", secret: SIEM_SECRET }, "PUT")).status).toBe(400);
			expect((await call(ownerSession, `/api/orgs/${org.id}/siem`, { url: SIEM_URL }, "PUT")).status).toBe(400);
			expect((await call(ownerSession, `/api/orgs/${org.id}/siem`, { url: SIEM_URL, secret: "short-secret" }, "PUT")).status).toBe(400);
			expect((await call(ownerSession, `/api/orgs/${org.id}/siem`, { url: SIEM_URL, secret: SIEM_SECRET, subscribedEvents: [] }, "PUT")).status).toBe(400);
			expect((await call(ownerSession, `/api/orgs/${org.id}/siem`, { url: SIEM_URL, secret: SIEM_SECRET, subscribedEvents: ["bad event!"] }, "PUT")).status).toBe(400);

			const configured = await call(ownerSession, `/api/orgs/${org.id}/siem`, { url: SIEM_URL, secret: SIEM_SECRET, subscribedEvents: ["*"], enabled: true }, "PUT");
			expect(configured.status).toBe(200);
			const configuredText = await configured.text();
			expect(configuredText).not.toContain(SIEM_SECRET);
			expect(JSON.parse(configuredText)).toMatchObject({ configured: true, siem: { url: SIEM_URL, enabled: true, hasSigningSecret: true } });
			const stored = test.db.query<Record<string, unknown>>("SELECT * FROM organization_siem_webhooks WHERE organization_id = ?", org.id)[0];
			expect(JSON.stringify(stored)).not.toContain(SIEM_SECRET);
			expect(stored.signing_secret_encrypted).not.toBe(SIEM_SECRET);

			// Configuration test delivers a signed, redacted event.
			const tested = await call(ownerSession, `/api/orgs/${org.id}/siem/test`, {});
			expect(tested.status).toBe(200);
			expect(await tested.json()).toEqual({ delivered: true, status: 204, errorCode: null });
			expect(captures).toHaveLength(1);
			const delivery = captures[0];
			expect(delivery.url).toBe(SIEM_URL);
			expect(delivery.init.method).toBe("POST");
			expect(delivery.init.redirect).toBe("error");
			const headers = new Headers(delivery.init.headers);
			expect(headers.get("x-agentguard-event")).toBe("security.siem_test");
			const timestamp = headers.get("x-agentguard-timestamp") ?? "";
			const body = String(delivery.init.body);
			expect(headers.get("x-agentguard-signature")).toBe(`sha256=${await hmacSha256Hex(SIEM_SECRET, `${timestamp}.${body}`)}`);
			expect(JSON.parse(body)).toMatchObject({ event: "security.siem_test", organizationId: org.id, severity: "info" });
			const siemRow = test.db.query<Record<string, unknown>>("SELECT last_status, last_delivery_at FROM organization_siem_webhooks WHERE organization_id = ?", org.id)[0];
			expect(siemRow.last_status).toBe("delivered_204");
			expect(siemRow.last_delivery_at).toBeTypeOf("number");
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'siem.tested'", org.id)[0].count).toBe(1);

			const status = await call(ownerSession, `/api/orgs/${org.id}/siem`);
			expect(status.status).toBe(200);
			expect(await status.text()).not.toContain(SIEM_SECRET);

			// Direct delivery error modes.
			const config = { url: SIEM_URL, signing_secret_encrypted: String(stored.signing_secret_encrypted) };
			const payload = { id: "evt-1", event: "auth.login", severity: "info" as const, occurredAt: 123, organizationId: org.id };
			mode = "fail";
			expect(await deliverSiemWebhook(test.env, config, payload)).toMatchObject({ ok: false, status: 500, errorCode: "http_500" });
			mode = "ok";
			fetchMock.mockRejectedValueOnce(new TypeError("network down"));
			expect(await deliverSiemWebhook(test.env, { ...config, url: SIEM_URL }, payload)).toMatchObject({ ok: false, errorCode: "network_error" });
			fetchMock.mockRejectedValueOnce(Object.assign(new Error("aborted"), { name: "AbortError" }));
			expect(await deliverSiemWebhook(test.env, { ...config, url: SIEM_URL }, payload)).toMatchObject({ ok: false, errorCode: "timeout" });
			expect(await deliverSiemWebhook(test.env, { ...config, url: "https://127.0.0.1/events" }, payload)).toMatchObject({ ok: false, errorCode: "invalid_url" });

			// Removing SIEM requires confirmation; non-owner roles are denied.
			expect((await call(ownerSession, `/api/orgs/${org.id}/siem`, {}, "DELETE")).status).toBe(400);
			expect((await call(analystSession, `/api/orgs/${org.id}/siem`, { confirm: true }, "DELETE")).status).toBe(403);
			expect((await call(ownerSession, `/api/orgs/${org.id}/siem`, { confirm: true }, "DELETE")).status).toBe(200);
			expect(test.db.query("SELECT COUNT(*) AS count FROM organization_siem_webhooks WHERE organization_id = ?", org.id)[0].count).toBe(0);
		} finally {
			test.cleanup();
		}
	});
});

describe("security event outbox coverage for direct audit events", () => {
	it("queues outbox events for registration, organization creation, ownership transfer, organization deletion, and account deletion", async () => {
		const { test, org, analyst, analystSession, ownerSession } = await setup();
		try {
			const register = await handlePlatformRequest(apiRequest("/api/register", {
				body: { name: "New Owner", email: "new-outbox-owner@example.test", organizationName: "Outbox Registered Org", password: "long-enough-password-123" }
			}), test.env, test.ctx as never);
			expect(register.status).toBe(202);
			const registeredOrg = test.db.query<{ id: string }>("SELECT id FROM organizations WHERE name = 'Outbox Registered Org'")[0];
			const registrationEvents = test.db.query<{ event_type: string }>("SELECT event_type FROM security_event_outbox WHERE organization_id = ? ORDER BY event_type", registeredOrg.id);
			expect(registrationEvents.map(row => row.event_type)).toEqual(["auth.registered", "organization.created"]);

			const call = (session: { token: string; csrf: string }, path: string, body?: unknown, method?: string) =>
				handlePlatformRequest(apiRequest(path, { session, method, body }), test.env, test.ctx as never);
			const createdOrg = await call(ownerSession, "/api/orgs", { name: "Outbox Session Org" }, "POST");
			expect(createdOrg.status).toBe(201);
			const createdOrgId = (await createdOrg.json() as { id: string }).id;
			expect(test.db.query("SELECT COUNT(*) AS count FROM security_event_outbox WHERE organization_id = ? AND event_type = 'organization.created'", createdOrgId)[0].count).toBe(1);

			const transferred = await call(ownerSession, `/api/orgs/${org.id}/transfer-ownership`, { userId: analyst.id, password: DEFAULT_PASSWORD, confirm: "TRANSFER" });
			expect(transferred.status).toBe(200);
			expect(test.db.query("SELECT COUNT(*) AS count FROM security_event_outbox WHERE organization_id = ? AND event_type = 'organization.ownership_transferred'", org.id)[0].count).toBe(1);

			const deletedOrg = await call(analystSession, `/api/orgs/${org.id}`, { confirm: org.name, password: DEFAULT_PASSWORD }, "DELETE");
			expect(deletedOrg.status).toBe(200);
			expect(test.db.query("SELECT COUNT(*) AS count FROM security_event_outbox WHERE organization_id = ? AND event_type = 'organization.deleted'", org.id)[0].count).toBe(1);

			const member = await seedUser(test.db, { email: "outbox-delete-member@example.test" });
			const deleteOrg = seedOrganization(test.db, { name: "Outbox Account Delete Org" });
			seedMembership(test.db, deleteOrg.id, member.id, "analyst");
			const accountSession = await seedSession(test.db, { userId: member.id, organizationId: deleteOrg.id, token: "outbox-member-delete-session" });
			const accountDelete = await call(accountSession, "/api/account", { password: DEFAULT_PASSWORD, confirm: "DELETE" }, "DELETE");
			expect(accountDelete.status).toBe(200);
			expect(test.db.query("SELECT COUNT(*) AS count FROM security_event_outbox WHERE organization_id = ? AND event_type = 'account.deleted'", deleteOrg.id)[0].count).toBe(1);
			expect(test.db.query("SELECT COUNT(*) AS count FROM security_event_outbox WHERE organization_id IS NULL AND event_type = 'account.deleted'")[0].count).toBe(1);
			const accountAudit = test.db.query<{ id: string }>("SELECT id FROM audit_logs WHERE organization_id = ? AND event_type = 'account.deleted'", deleteOrg.id)[0];
			const accountOutbox = test.db.query<{ id: string }>("SELECT id FROM security_event_outbox WHERE organization_id = ? AND event_type = 'account.deleted'", deleteOrg.id)[0];
			expect(accountOutbox.id).toBe(accountAudit.id);
		} finally {
			test.cleanup();
		}
	});
});

describe("security event outbox retries, dead-letter handling, and APIs", () => {
	it("retries with exponential backoff, dead-letters, retries manually, delivers, skips, and discards", async () => {
		const { test, org, otherOrg, ownerSession, analystSession, otherSession } = await setup();
		try {
			const base = `/api/orgs/${org.id}`;
			const call = (session: { token: string; csrf: string }, path: string, body?: unknown, method?: string) =>
				handlePlatformRequest(apiRequest(path, { session, method, body }), test.env, test.ctx as never);
			const captures: Array<{ url: string; init: RequestInit }> = [];
			let mode: "ok" | "fail" = "fail";
			const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				captures.push({ url: String(input), init: init ?? {} });
				if (mode === "fail") return new Response("failure", { status: 500 });
				return new Response(null, { status: 204 });
			});
			vi.stubGlobal("fetch", fetchMock);

			expect((await call(ownerSession, `${base}/siem`, { url: SIEM_URL, secret: SIEM_SECRET, subscribedEvents: ["*"], enabled: true }, "PUT")).status).toBe(200);
			test.db.execute("DELETE FROM security_event_outbox WHERE organization_id = ?", org.id);
			const createdKey = await call(ownerSession, `${base}/api-keys`, { name: "Outbox key", scopes: ["org:read"], expiresInDays: 7 });
			expect(createdKey.status).toBe(201);
			const keyToken = (await createdKey.json() as { token: string }).token;
			const outboxRow = test.db.query<{ id: string; created_at: number; status: string; attempts: number; available_at: number }>("SELECT id, created_at, status, attempts, available_at FROM security_event_outbox WHERE organization_id = ? AND event_type = 'api_key.created'", org.id)[0];
			expect(outboxRow.status).toBe("pending");
			expect(outboxRow.attempts).toBe(0);
			let now = outboxRow.created_at;
			const rowEvents = () => test.db.query<{ id: string; event_type: string; status: string; attempts: number; available_at: number; last_error: string | null; delivery_note: string | null; delivered_at: number | null }>("SELECT id, event_type, status, attempts, available_at, last_error, delivery_note, delivered_at FROM security_event_outbox WHERE organization_id = ? ORDER BY created_at ASC, rowid ASC", org.id);

			// First failure schedules a 30 second backoff.
			let summary = await processSecurityOutbox(test.env, { now, limit: 20 });
			expect(summary).toMatchObject({ processed: 1, retried: 1, delivered: 0, deadLettered: 0 });
			let row = rowEvents().find(item => item.id === outboxRow.id)!;
			expect(row).toMatchObject({ status: "pending", attempts: 1, available_at: now + 30, last_error: "http_500", delivery_note: "retry_1" });
			expect(captures).toHaveLength(1);
			const firstHeaders = new Headers(captures[0].init.headers);
			const firstBody = String(captures[0].init.body);
			expect(firstHeaders.get("x-agentguard-signature")).toBe(`sha256=${await hmacSha256Hex(SIEM_SECRET, `${firstHeaders.get("x-agentguard-timestamp")}.${firstBody}`)}`);
			expect(firstBody).not.toContain(keyToken);
			expect(firstBody).not.toContain(SIEM_SECRET);
			expect(captures[0].init.redirect).toBe("error");

			// Not due yet.
			expect(await processSecurityOutbox(test.env, { now: now + 10, limit: 20 })).toMatchObject({ processed: 0 });
			// 30s -> second failure schedules 60s.
			now += 30;
			summary = await processSecurityOutbox(test.env, { now, limit: 20 });
			expect(summary).toMatchObject({ processed: 1, retried: 1 });
			row = rowEvents().find(item => item.id === outboxRow.id)!;
			expect(row).toMatchObject({ attempts: 2, available_at: now + 60, delivery_note: "retry_2" });
			// 60s -> third schedules 120s.
			now += 60;
			expect(await processSecurityOutbox(test.env, { now, limit: 20 })).toMatchObject({ processed: 1, retried: 1 });
			row = rowEvents().find(item => item.id === outboxRow.id)!;
			expect(row).toMatchObject({ attempts: 3, available_at: now + 120, delivery_note: "retry_3" });
			// 120s -> fourth schedules 240s.
			now += 120;
			expect(await processSecurityOutbox(test.env, { now, limit: 20 })).toMatchObject({ processed: 1, retried: 1 });
			row = rowEvents().find(item => item.id === outboxRow.id)!;
			expect(row).toMatchObject({ attempts: 4, available_at: now + 240, delivery_note: "retry_4" });
			// 240s -> fifth reaches max attempts and dead-letters.
			now += 240;
			summary = await processSecurityOutbox(test.env, { now, limit: 20 });
			expect(summary).toMatchObject({ processed: 1, deadLettered: 1, retried: 0 });
			row = rowEvents().find(item => item.id === outboxRow.id)!;
			expect(row).toMatchObject({ status: "dead_letter", attempts: 5, last_error: "http_500", delivery_note: "attempts_5" });
			expect(captures).toHaveLength(5);
			expect(await processSecurityOutbox(test.env, { now: now + 1000, limit: 20 })).toMatchObject({ processed: 0 });

			// Outbox API authorization, filtering, retry, and discard.
			expect((await call(analystSession, `${base}/security/outbox`)).status).toBe(403);
			expect((await call(otherSession, `${base}/security/outbox`)).status).toBe(404);
			expect((await call(otherSession, `/api/orgs/${otherOrg.id}/security/outbox`)).status).toBe(200);
			expect((await call(ownerSession, `${base}/security/outbox?status=invalid`)).status).toBe(400);
			const listed = await call(ownerSession, `${base}/security/outbox?status=dead_letter`);
			expect(listed.status).toBe(200);
			const listedBody = await listed.json() as { events: Array<{ id: string }>; counts: Record<string, number>; siemConfigured: boolean };
			expect(listedBody.siemConfigured).toBe(true);
			expect(listedBody.counts.dead_letter).toBe(1);
			expect(listedBody.events.some(item => item.id === outboxRow.id)).toBe(true);
			expect((await call(ownerSession, `${base}/security/outbox/${outboxRow.id}/retry`, {})).status).toBe(400);
			expect((await call(otherSession, `${base}/security/outbox/${outboxRow.id}/retry`, { confirm: true })).status).toBe(404);
			expect((await call(ownerSession, `${base}/security/outbox/${outboxRow.id}/retry`, { confirm: true })).status).toBe(200);
			row = rowEvents().find(item => item.id === outboxRow.id)!;
			expect(row).toMatchObject({ status: "pending", attempts: 0, last_error: null, delivery_note: null, delivered_at: null });
			expect((await call(ownerSession, `${base}/security/outbox/${outboxRow.id}/retry`, { confirm: true })).status).toBe(404);

			// A successful processing run delivers the retried event.
			mode = "ok";
			const processNow = rowEvents().find(item => item.id === outboxRow.id)!.available_at;
			summary = await processSecurityOutbox(test.env, { now: processNow, limit: 20 });
			expect(summary).toMatchObject({ processed: 1, delivered: 1 });
			row = rowEvents().find(item => item.id === outboxRow.id)!;
			expect(row).toMatchObject({ status: "delivered", delivered_at: processNow, delivery_note: "http_204" });
			expect(test.db.query<{ last_status: string }>("SELECT last_status FROM organization_siem_webhooks WHERE organization_id = ?", org.id)[0].last_status).toBe("delivered_204");

			// Dead-letter discard via API.
			test.db.execute("DELETE FROM security_event_outbox WHERE organization_id = ?", org.id);
			const second = await call(ownerSession, `${base}/api-keys`, { name: "Discard key", scopes: ["org:read"], expiresInDays: 7 });
			expect(second.status).toBe(201);
			const secondRow = rowEvents().find(item => item.event_type === "api_key.created" && item.status === "pending")!;
			test.db.execute("UPDATE security_event_outbox SET status = 'dead_letter', attempts = 5, last_error = 'http_500', delivery_note = 'attempts_5' WHERE id = ?", secondRow.id);
			expect((await call(ownerSession, `${base}/security/outbox/${secondRow.id}`, {}, "DELETE")).status).toBe(400);
			expect((await call(ownerSession, `${base}/security/outbox/${secondRow.id}`, { confirm: true }, "DELETE")).status).toBe(200);
			expect(rowEvents().some(item => item.id === secondRow.id)).toBe(false);
			expect((await call(ownerSession, `${base}/security/outbox/${secondRow.id}`, { confirm: true }, "DELETE")).status).toBe(404);

			// Unsubscribed and unconfigured SIEM events are skipped, not retried.
			expect((await call(ownerSession, `${base}/siem`, { url: SIEM_URL, secret: SIEM_SECRET, subscribedEvents: ["auth.login"], enabled: true }, "PUT")).status).toBe(200);
			test.db.execute("DELETE FROM security_event_outbox WHERE organization_id = ?", org.id);
			const third = await call(ownerSession, `${base}/api-keys`, { name: "Skip unsubscribed", scopes: ["org:read"], expiresInDays: 7 });
			expect(third.status).toBe(201);
			const skipNow = Math.floor(Date.now() / 1000) + 1000;
			test.db.execute("UPDATE security_event_outbox SET available_at = ? WHERE organization_id = ? AND status = 'pending'", skipNow - 100, org.id);
			summary = await processSecurityOutbox(test.env, { now: skipNow, limit: 20 });
			expect(summary).toMatchObject({ skipped: 1, retried: 0 });
			let skipRows = rowEvents().filter(item => item.status === "skipped");
			expect(skipRows.some(item => item.delivery_note === "event_not_subscribed")).toBe(true);

			expect((await call(ownerSession, `${base}/siem`, { confirm: true }, "DELETE")).status).toBe(200);
			test.db.execute("DELETE FROM security_event_outbox WHERE organization_id = ?", org.id);
			const fourth = await call(ownerSession, `${base}/api-keys`, { name: "Skip unconfigured", scopes: ["org:read"], expiresInDays: 7 });
			expect(fourth.status).toBe(201);
			test.db.execute("UPDATE security_event_outbox SET available_at = ? WHERE organization_id = ? AND status = 'pending'", skipNow - 100, org.id);
			summary = await processSecurityOutbox(test.env, { now: skipNow, limit: 20 });
			expect(summary).toMatchObject({ skipped: 1, retried: 0 });
			skipRows = rowEvents().filter(item => item.status === "skipped");
			expect(skipRows.some(item => item.delivery_note === "siem_not_configured")).toBe(true);

			// Process endpoint requires step-up and returns a summary.
			expect((await call(ownerSession, `${base}/siem`, { url: SIEM_URL, secret: SIEM_SECRET, subscribedEvents: ["*"], enabled: true }, "PUT")).status).toBe(200);
			test.db.execute("DELETE FROM security_event_outbox WHERE organization_id = ?", org.id);
			const fifth = await call(ownerSession, `${base}/api-keys`, { name: "Process key", scopes: ["org:read"], expiresInDays: 7 });
			expect(fifth.status).toBe(201);
			test.db.execute("UPDATE security_event_outbox SET available_at = ? WHERE organization_id = ? AND status = 'pending'", Math.floor(Date.now() / 1000) - 100, org.id);
			expect((await call(analystSession, `${base}/security/outbox/process`, {})).status).toBe(403);
			const processed = await call(ownerSession, `${base}/security/outbox/process`, {});
			expect(processed.status).toBe(200);
			expect(await processed.json()).toMatchObject({ ok: true, processed: 1, delivered: 1 });
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'outbox.process_requested'", org.id)[0].count).toBe(1);
			expect(captures.some(item => new Headers(item.init.headers).get("x-agentguard-event") === "api_key.created")).toBe(true);
		} finally {
			test.cleanup();
		}
	});
});

describe("security event outbox organization scoping", () => {
	it("processes only the supplied organization's pending rows and leaves others queued", async () => {
		const test = createTestEnv();
		try {
			const org = seedOrganization(test.db, { name: "Scoped Org" });
			const otherOrg = seedOrganization(test.db, { name: "Other Org" });
			await recordAuditEvent(test.env, org.id, null, "monitoring.incident_opened", { incident_id: "inc-1" });
			await recordAuditEvent(test.env, org.id, null, "monitoring.incident_opened", { incident_id: "inc-2" });
			await recordAuditEvent(test.env, otherOrg.id, null, "monitoring.incident_opened", { incident_id: "inc-3" });

			const outboxRow = test.db.query<{ created_at: number }>("SELECT created_at FROM security_event_outbox WHERE organization_id = ? AND event_type = 'monitoring.incident_opened'", org.id)[0];
			const summary = await processSecurityOutbox(test.env, { organizationId: org.id, now: outboxRow.created_at, limit: 10 });

			expect(summary.processed).toBe(2);
			const orgPending = test.db.query("SELECT COUNT(*) AS count FROM security_event_outbox WHERE organization_id = ? AND status = 'pending'", org.id)[0].count;
			const otherPending = test.db.query("SELECT COUNT(*) AS count FROM security_event_outbox WHERE organization_id = ? AND status = 'pending'", otherOrg.id)[0].count;
			expect(orgPending).toBe(0);
			expect(otherPending).toBe(1);
		} finally {
			test.cleanup();
		}
	});
});


describe("SIEM outbox lease fencing and idempotency", () => {
	it("uses an atomic claim when two processors race for one pending event", async () => {
		const { test, org, owner, ownerSession } = await setup();
		try {
			const base = `/api/orgs/${org.id}`;
			const call = (path: string, body?: unknown, method?: string) =>
				handlePlatformRequest(apiRequest(path, { session: ownerSession, method, body }), test.env, test.ctx as never);
			expect((await call(`${base}/siem`, { url: SIEM_URL, secret: SIEM_SECRET, subscribedEvents: ["*"], enabled: true }, "PUT")).status).toBe(200);
			test.db.execute("DELETE FROM security_event_outbox WHERE organization_id = ?", org.id);
			await recordAuditEvent(test.env, org.id, owner.id, "monitoring.incident_opened", { incident_id: "race-1" });
			const row = test.db.query<{ id: string; created_at: number }>("SELECT id, created_at FROM security_event_outbox WHERE organization_id = ? AND event_type = 'monitoring.incident_opened'", org.id)[0];
			const captures: Headers[] = [];
			const fetchMock = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
				captures.push(new Headers(init?.headers));
				return new Response(null, { status: 204 });
			});
			vi.stubGlobal("fetch", fetchMock);
			const [first, second] = await Promise.all([
				processSecurityOutbox(test.env, { now: row.created_at, organizationId: org.id }),
				processSecurityOutbox(test.env, { now: row.created_at, organizationId: org.id })
			]);
			expect(first.processed + second.processed).toBe(1);
			expect(fetchMock).toHaveBeenCalledTimes(1);
			expect(captures[0].get("idempotency-key")).toBe(row.id);
			expect(test.db.query<{ status: string; lease_token: string | null }>("SELECT status, lease_token FROM security_event_outbox WHERE id = ?", row.id)[0]).toEqual({ status: "delivered", lease_token: null });
		} finally {
			test.cleanup();
		}
	});

	it("prevents a stale worker from finalizing after a later processor reclaims the lease", async () => {
		const { test, org, owner, ownerSession } = await setup();
		try {
			const base = `/api/orgs/${org.id}`;
			const call = (path: string, body?: unknown, method?: string) =>
				handlePlatformRequest(apiRequest(path, { session: ownerSession, method, body }), test.env, test.ctx as never);
			expect((await call(`${base}/siem`, { url: SIEM_URL, secret: SIEM_SECRET, subscribedEvents: ["*"], enabled: true }, "PUT")).status).toBe(200);
			test.db.execute("DELETE FROM security_event_outbox WHERE organization_id = ?", org.id);
			await recordAuditEvent(test.env, org.id, owner.id, "monitoring.incident_opened", { incident_id: "stale-1" });
			const row = test.db.query<{ id: string; created_at: number }>("SELECT id, created_at FROM security_event_outbox WHERE organization_id = ? AND event_type = 'monitoring.incident_opened'", org.id)[0];
			let releaseFirst!: () => void;
			let markFirstStarted!: () => void;
			const firstStarted = new Promise<void>(resolve => { markFirstStarted = resolve; });
			const firstGate = new Promise<void>(resolve => { releaseFirst = resolve; });
			const captures: Headers[] = [];
			let requests = 0;
			const fetchMock = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
				requests++;
				captures.push(new Headers(init?.headers));
				if (requests === 1) {
					markFirstStarted();
					await firstGate;
				}
				return new Response(null, { status: 204 });
			});
			vi.stubGlobal("fetch", fetchMock);
			const staleRun = processSecurityOutbox(test.env, { now: row.created_at, organizationId: org.id });
			await firstStarted;
			const reclaimedAt = row.created_at + 91;
			const newRun = await processSecurityOutbox(test.env, { now: reclaimedAt, organizationId: org.id });
			releaseFirst();
			const staleSummary = await staleRun;
			expect(newRun.delivered).toBe(1);
			expect(staleSummary.delivered).toBe(0);
			expect(fetchMock).toHaveBeenCalledTimes(2);
			expect(captures[0].get("idempotency-key")).toBe(row.id);
			expect(captures[1].get("idempotency-key")).toBe(row.id);
			expect(test.db.query<{ status: string; delivered_at: number; attempts: number; lease_token: string | null }>("SELECT status, delivered_at, attempts, lease_token FROM security_event_outbox WHERE id = ?", row.id)[0]).toEqual({
				status: "delivered", delivered_at: reclaimedAt, attempts: 2, lease_token: null
			});
		} finally {
			test.cleanup();
		}
	});
});
