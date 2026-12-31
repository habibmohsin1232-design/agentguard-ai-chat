import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import type { Env } from "../src/types";
import { handlePlatformRequest } from "../src/platform";
import { can, configuredAppOrigin, hashPassword, sha256, trustedEmailBaseUrl, validEmail, validPassword, verifyPassword } from "../src/security";

async function withCloudflarePbkdf2Limit<T>(run: (iterations: number[]) => Promise<T>): Promise<{ result: T; iterations: number[] }> {
	const iterations: number[] = [];
	const subtle = crypto.subtle;
	const original = subtle.deriveBits.bind(subtle);
	const spy = vi.spyOn(subtle, "deriveBits").mockImplementation(async (algorithm, baseKey, length) => {
		if (typeof algorithm === "object" && algorithm !== null && "iterations" in algorithm) {
			const requested = Number(algorithm.iterations);
			iterations.push(requested);
			if (requested > 100_000) {
				throw new Error(`Pbkdf2 failed: iteration counts above 100000 are not supported (requested ${requested}).`);
			}
		}
		return original(algorithm, baseKey, length);
	});
	try {
		return { result: await run(iterations), iterations };
	} finally {
		spy.mockRestore();
	}
}

describe("credential primitives and policy", () => {
	it("hashes passwords with a versioned multi-stage PBKDF2 encoding and verifies them", async () => {
		const encoded = await hashPassword("long-safe-password-123");
		expect(encoded).toMatch(/^pbkdf2-sha256-v2\$70000\$[A-Za-z0-9_-]{22}\$[A-Za-z0-9_-]{22}\$[A-Za-z0-9_-]{22}\$[A-Za-z0-9_-]{43}$/);
		expect(encoded).not.toContain("long-safe-password-123");
		expect(await verifyPassword("long-safe-password-123", encoded)).toBe(true);
		expect(await verifyPassword("wrong-password", encoded)).toBe(false);
		const second = await hashPassword("long-safe-password-123");
		expect(second).not.toBe(encoded);
		expect(second.split("$").slice(2, 5)).not.toEqual(encoded.split("$").slice(2, 5));
		expect(await verifyPassword("long-safe-password-123", second)).toBe(true);
	});

	it("keeps every WebCrypto PBKDF2 call within Cloudflare's 100,000-iteration limit", async () => {
		const { result, iterations } = await withCloudflarePbkdf2Limit(async () => {
			const encoded = await hashPassword("long-safe-password-123");
			return verifyPassword("long-safe-password-123", encoded);
		});
		expect(result).toBe(true);
		expect(iterations).toHaveLength(6);
		expect(Math.max(...iterations)).toBeLessThanOrEqual(100_000);
		expect(iterations.slice(0, 3).reduce((sum, value) => sum + value, 0)).toBe(210_000);
		expect(iterations.slice(3, 6).reduce((sum, value) => sum + value, 0)).toBe(210_000);
	});

	it("rejects malformed and unsupported legacy password hashes safely", async () => {
		const malformed = [
			"",
			"not-a-hash",
			"pbkdf2-sha256-v2$70000$bad$bad$bad$bad",
			"pbkdf2-sha256-v2$100001$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			"pbkdf2-sha256-v2$70000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			"pbkdf2-sha256-v2$70000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA$!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
		];
		for (const encoded of malformed) {
			expect(await verifyPassword("long-safe-password-123", encoded)).toBe(false);
		}
		const legacy = "pbkdf2-sha256$210000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
		const { result, iterations } = await withCloudflarePbkdf2Limit(() => verifyPassword("long-safe-password-123", legacy));
		expect(result).toBe(false);
		expect(Math.max(...iterations)).toBeLessThanOrEqual(100_000);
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

	it("uses the versioned dummy login hash within Cloudflare's PBKDF2 limit", async () => {
		const { result: response, iterations } = await withCloudflarePbkdf2Limit(() =>
			handlePlatformRequest(new Request("https://agentguard.test/api/login", {
				method: "POST",
				headers: { Origin: "https://agentguard.test", "Content-Type": "application/json" },
				body: JSON.stringify({ email: "missing@example.test", password: "long-password-123" })
			}), env())
		);
		expect(response.status).toBe(401);
		expect(iterations).toHaveLength(3);
		expect(Math.max(...iterations)).toBeLessThanOrEqual(100_000);
		expect(iterations.reduce((sum, value) => sum + value, 0)).toBe(210_000);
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
