import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Env } from "../src/types";
import { handlePlatformRequest } from "../src/platform";
import { can, hashPassword, sha256, validEmail, validPassword, verifyPassword } from "../src/security";

describe("credential primitives and policy", () => {
	it("hashes passwords with a salted PBKDF2 encoding and verifies them", async () => {
		const encoded = await hashPassword("long-safe-password-123");
		expect(encoded).toMatch(/^pbkdf2-sha256\$210000\$/);
		expect(encoded).not.toContain("long-safe-password-123");
		expect(await verifyPassword("long-safe-password-123", encoded)).toBe(true);
		expect(await verifyPassword("wrong-password", encoded)).toBe(false);
	});

	it("uses an irreversible token digest", async () => {
		const token = "random-token-value";
		expect(await sha256(token)).not.toBe(token);
		expect(await sha256(token)).toBe(await sha256(token));
	});

	it("validates emails and bounded passwords", () => {
		expect(validEmail("user@example.test")).toBe(true);
		expect(validEmail("bad-address")).toBe(false);
		expect(validPassword("a sufficiently long password")).toBe(true);
		expect(validPassword("short")).toBe(false);
		expect(validPassword("x".repeat(129))).toBe(false);
	});

	it("enforces role permissions independently from UI state", () => {
		expect(can("owner", "members:manage")).toBe(true);
		expect(can("admin", "audit:read")).toBe(true);
		expect(can("analyst", "assess:create")).toBe(true);
		expect(can("analyst", "members:manage")).toBe(false);
		expect(can("viewer", "assess:read")).toBe(true);
		expect(can("viewer", "assess:create")).toBe(false);
		expect(can("viewer", "chat:use")).toBe(false);
	});
});

describe("protected API boundary", () => {
	const env = (first: (sql: string) => unknown = () => null) => ({
		AI: { run: async () => new ReadableStream() },
		ASSETS: { fetch: async () => new Response("asset") },
		DB: {
			prepare(sql: string) {
				return {
					bind() {
						return {
							first: async () => first(sql),
							run: async () => ({ meta: { changes: 0 } }),
							all: async () => ({ results: [] })
						};
					}
				};
			},
			batch: async () => []
		}
	}) as unknown as Env;

	it("rejects organization endpoints without a session", async () => {
		const response = await handlePlatformRequest(new Request("https://agentguard.test/api/orgs"), env());
		expect(response.status).toBe(401);
	});

	it("does not disclose or serve another tenant to a valid member session", async () => {
		const database = env(sql => sql.includes("FROM sessions s") ? {
			id: "session-id",
			user_id: "user-id",
			email: "user@example.test",
			display_name: "Example User",
			csrf_hash: "unused",
			active_org_id: null,
			expires_at: Math.floor(Date.now() / 1000) + 3600
		} : null);
		const response = await handlePlatformRequest(new Request("https://agentguard.test/api/orgs/another-tenant/audit-logs", {
			headers: { Cookie: "__Host-agentguard_session=raw-session-token" }
		}), database);
		expect(response.status).toBe(404);
	});

	it("requires an exact same-origin header for state-changing requests", async () => {
		const response = await handlePlatformRequest(new Request("https://agentguard.test/api/register", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({})
		}), env());
		expect(response.status).toBe(403);
	});

	it("rejects malformed, wrong-content-type, and oversized JSON input", async () => {
		const origin = "https://agentguard.test";
		const malformed = await handlePlatformRequest(new Request(`${origin}/api/register`, {
			method: "POST",
			headers: { Origin: origin, "Content-Type": "application/json" },
			body: "{"
		}), env());
		expect(malformed.status).toBe(400);

		const wrongType = await handlePlatformRequest(new Request(`${origin}/api/register`, {
			method: "POST",
			headers: { Origin: origin, "Content-Type": "text/plain" },
			body: "{}"
		}), env());
		expect(wrongType.status).toBe(415);

		const oversized = await handlePlatformRequest(new Request(`${origin}/api/register`, {
			method: "POST",
			headers: { Origin: origin, "Content-Type": "application/json" },
			body: JSON.stringify({ value: "x".repeat(70_000) })
		}), env());
		expect(oversized.status).toBe(413);
	});

	it("denies a viewer's AI chat request before invoking the model", async () => {
		const database = env(sql => {
			if (sql.includes("FROM sessions s")) return {
				id: "session-id",
				user_id: "viewer-id",
				email: "viewer@example.test",
				display_name: "Viewer",
				csrf_hash: "unused",
				active_org_id: null,
				expires_at: Math.floor(Date.now() / 1000) + 3600
			};
			if (sql.includes("SELECT role FROM organization_members")) return { role: "viewer" };
			return null;
		});
		const response = await handlePlatformRequest(new Request("https://agentguard.test/api/orgs/org-id/chat", {
			method: "POST",
			headers: {
				Origin: "https://agentguard.test",
				Cookie: "__Host-agentguard_session=raw-session-token",
				"Content-Type": "application/json"
			},
			body: JSON.stringify({ messages: [{ role: "user", content: "Explain safe logging." }] })
		}), database);
		expect(response.status).toBe(403);
	});
});

describe("frontend XSS regression", () => {
	it("renders untrusted text without assigning innerHTML", () => {
		for (const path of ["public/chat.js", "public/agentguard.js"]) {
			expect(readFileSync(path, "utf8")).not.toMatch(/\.innerHTML\s*=/);
		}
	});
});
