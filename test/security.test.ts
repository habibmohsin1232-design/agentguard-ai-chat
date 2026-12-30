import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Env } from "../src/types";
import { handlePlatformRequest } from "../src/platform";
import { can, configuredAppOrigin, hashPassword, sha256, trustedEmailBaseUrl, validEmail, validPassword, verifyPassword } from "../src/security";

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
		expect(can("owner", "assess:manage")).toBe(true);
		expect(can("admin", "audit:read")).toBe(true);
		expect(can("analyst", "assess:create")).toBe(true);
		expect(can("analyst", "assess:manage")).toBe(false);
		expect(can("analyst", "members:manage")).toBe(false);
		expect(can("viewer", "assess:read")).toBe(true);
		expect(can("viewer", "assess:create")).toBe(false);
		expect(can("viewer", "chat:use")).toBe(false);
	});

	it("accepts only canonical configured origins", () => {
		expect(configuredAppOrigin("https://agentguard.example")).toBe("https://agentguard.example");
		expect(configuredAppOrigin("http://localhost:8787")).toBe("http://localhost:8787");
		expect(configuredAppOrigin("http://agentguard.example")).toBeNull();
		expect(configuredAppOrigin("https://user:pass@agentguard.example")).toBeNull();
		expect(configuredAppOrigin("https://agentguard.example/path")).toBeNull();
		expect(configuredAppOrigin("https://agentguard.example?x=1")).toBeNull();
		expect(configuredAppOrigin("not a url")).toBeNull();
	});

	it("requires a trusted matching link base for email links", () => {
		expect(trustedEmailBaseUrl({ APP_ORIGIN: "https://agentguard.example" })).toBe("https://agentguard.example");
		expect(trustedEmailBaseUrl({
			APP_ORIGIN: "https://agentguard.example",
			PUBLIC_APP_URL: "https://agentguard.example"
		})).toBe("https://agentguard.example");
		expect(trustedEmailBaseUrl({ APP_ORIGIN: "https://agentguard.example", PUBLIC_APP_URL: "https://evil.example" })).toBeNull();
		expect(trustedEmailBaseUrl({ APP_ORIGIN: undefined })).toBeNull();
		expect(trustedEmailBaseUrl({ APP_ORIGIN: "invalid" })).toBeNull();
	});
});

describe("protected API boundary", () => {
	const env = (first: (sql: string) => unknown = () => null, overrides: Record<string, unknown> = {}) => ({
		AI: { run: async () => new ReadableStream() },
		ASSETS: { fetch: async () => new Response("asset") },
		APP_ORIGIN: "https://agentguard.test",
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
		},
		...overrides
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

	it("fails closed when APP_ORIGIN is missing or invalid", async () => {
		for (const appOrigin of [undefined, "", "invalid", "http://agentguard.test", "https://agentguard.test/path"]) {
			const response = await handlePlatformRequest(new Request("https://agentguard.test/api/login", {
				method: "POST",
				headers: { Origin: "https://agentguard.test", "Content-Type": "application/json" },
				body: JSON.stringify({ email: "user@example.test", password: "long-password-123" })
			}), env(() => null, { APP_ORIGIN: appOrigin }));
			expect(response.status).toBe(403);
		}
	});

	it("accepts a state-changing request from the exact configured origin", async () => {
		const response = await handlePlatformRequest(new Request("https://agentguard.test/api/login", {
			method: "POST",
			headers: { Origin: "https://agentguard.test", "Content-Type": "application/json" },
			body: JSON.stringify({ email: "user@example.test", password: "long-password-123" })
		}), env());
		expect(response.status).toBe(401);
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

describe("frontend XSS and token handling regression", () => {
	it("renders untrusted text without assigning innerHTML", () => {
		expect(readFileSync("public/agentguard.js", "utf8")).not.toMatch(/\.innerHTML\s*=/);
	});

	it("reads reset and invitation tokens only from URL fragments", () => {
		const script = readFileSync("public/agentguard.js", "utf8");
		expect(script).toContain("initialUrl.hash");
		expect(script).not.toMatch(/searchParams\.get\(\s*["']token["']\s*\)/);
	});

	it("removes the legacy unused chat script", () => {
		expect(() => readFileSync("public/chat.js", "utf8")).toThrow();
	});

	it("references only dashboard element IDs that exist", () => {
		const html = readFileSync("public/index.html", "utf8");
		const script = readFileSync("public/agentguard.js", "utf8");
		const ids = new Set([...script.matchAll(/byId\("([^"]+)"\)/g)].map(match => match[1]));
		for (const id of ids) expect(html).toContain(`id="${id}"`);
	});
});
