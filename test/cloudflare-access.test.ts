import { afterEach, describe, expect, it, vi } from "vitest";
import { verifyCloudflareAccessRequest } from "../src/cloudflare-access";
import type { Env } from "../src/types";

afterEach(() => {
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

const RSA_ALGORITHM = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } as const;
const ACCESS_AUD = "agentguard-test-audience";
let domainCounter = 0;
let keyPairPromise: Promise<CryptoKeyPair> | null = null;
let publicJwkPromise: Promise<JsonWebKey> | null = null;

async function keys(): Promise<CryptoKeyPair> {
	keyPairPromise ??= crypto.subtle.generateKey(
		{ ...RSA_ALGORITHM, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
		true,
		["sign", "verify"]
	);
	return keyPairPromise;
}

async function publicJwk(): Promise<JsonWebKey> {
	publicJwkPromise ??= (async () => {
		const pair = await keys();
		return { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid: "access-test-key", use: "sig", alg: "RS256" };
	})();
	return publicJwkPromise;
}

function nextIssuer(): string {
	domainCounter += 1;
	return `https://team-${domainCounter}.cloudflareaccess.com`;
}

function b64url(value: string | Uint8Array): string {
	return Buffer.from(value).toString("base64url");
}

async function signedToken(
	issuer: string,
	claims: Record<string, unknown> = {},
	header: Record<string, unknown> = { alg: "RS256", typ: "JWT", kid: "access-test-key" },
	signer?: CryptoKey
): Promise<string> {
	const now = Math.floor(Date.now() / 1000);
	const payload = {
		iss: issuer,
		sub: "access-user-123",
		aud: [ACCESS_AUD],
		exp: now + 300,
		iat: now,
		nbf: now - 5,
		...claims
	};
	const input = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(payload))}`;
	const key = signer ?? (await keys()).privateKey;
	const signature = await crypto.subtle.sign(RSA_ALGORITHM, key, new TextEncoder().encode(input));
	return `${input}.${b64url(new Uint8Array(signature))}`;
}

function testEnv(overrides: Partial<Env> = {}): Env {
	return {
		AI: {} as Ai,
		ASSETS: { fetch: async () => new Response() },
		DB: {} as D1Database,
		...overrides
	} as Env;
}

function installJwksFetch(status = 200) {
	const fetchMock = vi.fn(async () => {
		if (status !== 200) return new Response("unavailable", { status });
		return new Response(JSON.stringify({ keys: [await publicJwk()] }), {
			status: 200,
			headers: { "Content-Type": "application/json" }
		});
	});
	vi.stubGlobal("fetch", fetchMock);
	return fetchMock;
}

function accessRequest(token?: string): Request {
	return new Request("https://agentguard.example.test/", {
		headers: token ? { "Cf-Access-Jwt-Assertion": token } : {}
	});
}

describe("Cloudflare Access JWT gate", () => {
	it("leaves local development unguarded only when Access is not configured", async () => {
		const fetchMock = installJwksFetch();
		expect(await verifyCloudflareAccessRequest(accessRequest(), testEnv())).toBeNull();
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it("fails closed when Access is required but its configuration is missing", async () => {
		const result = await verifyCloudflareAccessRequest(accessRequest(), testEnv({ CF_ACCESS_REQUIRED: "true" }));
		expect(result?.status).toBe(503);
	});

	it("fails closed on partial or malformed Access configuration", async () => {
		const partial = await verifyCloudflareAccessRequest(accessRequest(), testEnv({ CF_ACCESS_TEAM_DOMAIN: nextIssuer() }));
		const malformed = await verifyCloudflareAccessRequest(accessRequest(), testEnv({
			CF_ACCESS_TEAM_DOMAIN: "http://team.cloudflareaccess.com",
			CF_ACCESS_AUD: ACCESS_AUD
		}));
		expect(partial?.status).toBe(503);
		expect(malformed?.status).toBe(503);
	});

	it("rejects a missing Access assertion before fetching signing keys", async () => {
		const fetchMock = installJwksFetch();
		const result = await verifyCloudflareAccessRequest(
			accessRequest(),
			testEnv({ CF_ACCESS_TEAM_DOMAIN: nextIssuer(), CF_ACCESS_AUD: ACCESS_AUD })
		);
		expect(result?.status).toBe(403);
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it("accepts an RS256 token with the expected issuer, audience, and time claims", async () => {
		const issuer = nextIssuer();
		const token = await signedToken(issuer);
		const fetchMock = installJwksFetch();
		const result = await verifyCloudflareAccessRequest(
			accessRequest(token),
			testEnv({ CF_ACCESS_TEAM_DOMAIN: issuer, CF_ACCESS_AUD: ACCESS_AUD })
		);
		expect(result).toBeNull();
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it("rejects tokens with a wrong issuer, wrong audience, expiry, or future not-before claim", async () => {
		const fetchMock = installJwksFetch();
		const now = Math.floor(Date.now() / 1000);
		const cases = [
			{ issuer: "https://other.cloudflareaccess.com", claims: {} },
			{ issuer: nextIssuer(), claims: { aud: ["wrong-audience"] } },
			{ issuer: nextIssuer(), claims: { exp: now - 1 } },
			{ issuer: nextIssuer(), claims: { nbf: now + 120 } }
		];
		for (const item of cases) {
			const token = await signedToken(item.issuer, item.claims);
			const result = await verifyCloudflareAccessRequest(
				accessRequest(token),
				testEnv({ CF_ACCESS_TEAM_DOMAIN: item.issuer === "https://other.cloudflareaccess.com" ? nextIssuer() : item.issuer, CF_ACCESS_AUD: ACCESS_AUD })
			);
			expect(result?.status).toBe(403);
		}
		expect(fetchMock).toHaveBeenCalled();
	});

	it("rejects unsupported algorithms and altered signatures", async () => {
		const issuer = nextIssuer();
		installJwksFetch();
		const unsupported = await signedToken(issuer, {}, { alg: "HS256", typ: "JWT", kid: "access-test-key" });
		const altered = (await signedToken(issuer)).replace(/.$/, "A");
		const env = testEnv({ CF_ACCESS_TEAM_DOMAIN: issuer, CF_ACCESS_AUD: ACCESS_AUD });
		expect((await verifyCloudflareAccessRequest(accessRequest(unsupported), env))?.status).toBe(403);
		// Use a distinct team issuer so the altered token also exercises key lookup.
		const otherIssuer = nextIssuer();
		expect((await verifyCloudflareAccessRequest(accessRequest(altered), testEnv({ CF_ACCESS_TEAM_DOMAIN: otherIssuer, CF_ACCESS_AUD: ACCESS_AUD })))?.status).toBe(403);
	});

	it("returns a retryable server error when Cloudflare signing keys cannot be fetched", async () => {
		installJwksFetch(503);
		const issuer = nextIssuer();
		const token = await signedToken(issuer);
		const result = await verifyCloudflareAccessRequest(
			accessRequest(token),
			testEnv({ CF_ACCESS_TEAM_DOMAIN: issuer, CF_ACCESS_AUD: ACCESS_AUD })
		);
		expect(result?.status).toBe(503);
	});
});
