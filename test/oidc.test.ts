import { afterEach, describe, expect, it, vi } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { createPkcePair, discoverOidc, exchangeOidcCode, fetchJwks, stateHash, verifyIdToken } from "../src/oidc";
import { sha256 } from "../src/security";
import { APP_ORIGIN, apiRequest, createTestEnv, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

afterEach(() => {
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

function b64url(value: string | Uint8Array): string {
	return Buffer.from(value).toString("base64url");
}

function jsonResponse(data: unknown, status = 200): Response {
	return new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });
}

function cookieValue(response: Response, name: string): string {
	const header = response.headers.get("set-cookie") ?? "";
	return new RegExp(`${name}=([^;,]+)`).exec(header)?.[1] ?? "";
}

const RSA_ALGORITHM = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } as const;
const EC_ALGORITHM = { name: "ECDSA", hash: "SHA-256" } as const;

async function signJwt(claims: Record<string, unknown>, key: CryptoKey, header: Record<string, unknown>, algorithm: RsaHashedImportParams | EcKeyImportParams) {
	const signingInput = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(claims))}`;
	const signature = await crypto.subtle.sign(algorithm, key, new TextEncoder().encode(signingInput));
	return `${signingInput}.${b64url(new Uint8Array(signature))}`;
}

async function generateKeys() {
	const rsa = await crypto.subtle.generateKey({ ...RSA_ALGORITHM, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }, true, ["sign", "verify"]);
	const ec = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
	const rsaPublic = await crypto.subtle.exportKey("jwk", rsa.publicKey);
	const rsaPublicTwo = await crypto.subtle.exportKey("jwk", (await crypto.subtle.generateKey({ ...RSA_ALGORITHM, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }, true, ["sign", "verify"])).publicKey);
	const ecPublic = await crypto.subtle.exportKey("jwk", ec.publicKey);
	return {
		rsa,
		ec,
		rsaJwk: { ...rsaPublic, kid: "rsa-1", use: "sig", alg: "RS256" },
		rsaJwkTwo: { ...rsaPublicTwo, kid: "rsa-2", use: "sig", alg: "RS256" },
		ecJwk: { ...ecPublic, kid: "ec-1", use: "sig", alg: "ES256" }
	};
}

describe("OIDC discovery, PKCE, JWKS, and token verification", () => {
	it("validates discovery documents, PKCE pairs, code exchange, and JWKS safety", async () => {
		const discovery = {
			issuer: "https://idp.example.test",
			authorization_endpoint: "https://idp.example.test/authorize?tenant=one",
			token_endpoint: "https://idp.example.test/token",
			jwks_uri: "https://idp.example.test/jwks"
		};
		const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			if (url === "https://idp.example.test/.well-known/openid-configuration") return jsonResponse(discovery);
			if (url === "https://idp.example.test/token") {
				expect(init?.method).toBe("POST");
				expect(String(init?.body)).toContain("grant_type=authorization_code");
				expect(String(init?.body)).toContain("code=code-123");
				expect(String(init?.body)).toContain("code_verifier=verifier-123");
				expect(String(init?.body)).toContain("redirect_uri=https%3A%2F%2Fagentguard.test%2Fapi%2Fauth%2Fsso%2Fcallback");
				expect(new Headers(init?.headers).get("authorization")).toBe(`Basic ${btoa("client-id:client-secret")}`);
				return jsonResponse({ id_token: "header.payload.signature" });
			}
			if (url === "https://idp.example.test/jwks") return jsonResponse({ keys: [{ kty: "RSA", kid: "k1", n: "abc", e: "AQAB" }] });
			throw new Error(`Unexpected fetch ${url}`);
		});
		vi.stubGlobal("fetch", fetchMock);

		const result = await discoverOidc("https://idp.example.test/");
		expect(result).toEqual(discovery);
		expect(fetchMock).toHaveBeenCalledWith("https://idp.example.test/.well-known/openid-configuration", expect.objectContaining({ redirect: "error" }));

		// Unsafe issuers and endpoints are rejected before any network request.
		for (const unsafe of [
			"http://idp.example.test",
			"https://localhost",
			"https://127.0.0.1",
			"https://10.0.0.5",
			"https://172.16.0.1",
			"https://192.168.1.1",
			"https://169.254.169.254",
			"https://100.64.0.1",
			"https://[::1]",
			"https://[fd00::1]",
			"https://idp.internal",
			"https://idp.local",
			"https://user:pass@idp.example.test",
			"https://intranet"
		]) {
			expect(await discoverOidc(unsafe)).toBeNull();
		}
		expect(fetchMock).toHaveBeenCalledTimes(1);

		// Discovery issuer mismatch and unsafe endpoints are rejected.
		fetchMock.mockResolvedValueOnce(jsonResponse({ ...discovery, issuer: "https://other.example.test" }));
		expect(await discoverOidc("https://idp.example.test")).toBeNull();
		fetchMock.mockResolvedValueOnce(jsonResponse({ ...discovery, token_endpoint: "https://10.0.0.1/token" }));
		expect(await discoverOidc("https://idp.example.test")).toBeNull();
		fetchMock.mockResolvedValueOnce(jsonResponse({ ...discovery, jwks_uri: "http://idp.example.test/jwks" }));
		expect(await discoverOidc("https://idp.example.test")).toBeNull();
		fetchMock.mockResolvedValueOnce(jsonResponse({ ...discovery, authorization_endpoint: "https://idp.example.test/authorize#fragment" }));
		expect(await discoverOidc("https://idp.example.test")).toBeNull();
		fetchMock.mockResolvedValueOnce(jsonResponse({ ...discovery, token_endpoint: "https://127.0.0.1/token" }));
		expect(await discoverOidc("https://idp.example.test")).toBeNull();

		const pkce = await createPkcePair();
		expect(pkce.verifier.length).toBeGreaterThanOrEqual(43);
		expect(pkce.challenge).toBe(b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(pkce.verifier)))));
		expect(pkce.challenge).not.toContain("=");
		expect(await stateHash("state-value")).toBe(await sha256("state-value"));
		expect(await stateHash("state-value")).not.toBe(await stateHash("other-state"));

		const idToken = await exchangeOidcCode(result!, {
			code: "code-123",
			verifier: "verifier-123",
			redirectUri: `${APP_ORIGIN}/api/auth/sso/callback`,
			clientId: "client-id",
			clientSecret: "client-secret"
		});
		expect(idToken).toBe("header.payload.signature");
		fetchMock.mockResolvedValueOnce(jsonResponse({ error: "invalid_grant" }, 400));
		expect(await exchangeOidcCode(result!, {
			code: "bad",
			verifier: "verifier-123",
			redirectUri: `${APP_ORIGIN}/api/auth/sso/callback`,
			clientId: "client-id",
			clientSecret: "client-secret"
		})).toBeNull();

		const jwks = await fetchJwks("https://idp.example.test/jwks");
		expect(jwks).toHaveLength(1);
		expect(await fetchJwks("https://10.0.0.1/jwks")).toBeNull();
		fetchMock.mockResolvedValueOnce(jsonResponse({ keys: "not-an-array" }));
		expect(await fetchJwks("https://idp.example.test/jwks")).toBeNull();
	});

	it("verifies RSA and EC signatures and rejects invalid claims and keys", async () => {
		const { rsa, ec, rsaJwk, rsaJwkTwo, ecJwk } = await generateKeys();
		const now = Math.floor(Date.now() / 1000);
		const baseClaims = {
			iss: "https://idp.example.test",
			sub: "subject-123",
			aud: "agentguard-client",
			exp: now + 600,
			iat: now,
			nonce: "expected-nonce",
			email: "person@example.test",
			email_verified: true
		};
		const expected = { issuer: "https://idp.example.test", clientId: "agentguard-client", nonce: "expected-nonce", now };
		const rsaToken = await signJwt(baseClaims, rsa.privateKey, { alg: "RS256", kid: "rsa-1", typ: "JWT" }, RSA_ALGORITHM);
		expect(await verifyIdToken(rsaToken, [rsaJwk, rsaJwkTwo, ecJwk], expected)).toMatchObject({ sub: "subject-123", email: "person@example.test" });
		const ecToken = await signJwt(baseClaims, ec.privateKey, { alg: "ES256", kid: "ec-1", typ: "JWT" }, EC_ALGORITHM);
		expect(await verifyIdToken(ecToken, [rsaJwk, ecJwk], expected)).toMatchObject({ sub: "subject-123" });

		// Signature tamper and key confusion.
		const tampered = `${rsaToken.slice(0, -4)}AAAA`;
		expect(await verifyIdToken(tampered, [rsaJwk], expected)).toBeNull();
		expect(await verifyIdToken(rsaToken, [rsaJwkTwo], expected)).toBeNull();
		expect(await verifyIdToken(rsaToken, [rsaJwk, { ...rsaJwk }], expected)).toBeNull();
		expect(await verifyIdToken(`${b64url(JSON.stringify({ alg: "none", kid: "rsa-1" }))}.${b64url(JSON.stringify(baseClaims))}.`, [rsaJwk], expected)).toBeNull();

		// Claim validation.
		const signWith = (overrides: Record<string, unknown>) => signJwt({ ...baseClaims, ...overrides }, rsa.privateKey, { alg: "RS256", kid: "rsa-1" }, RSA_ALGORITHM);
		expect(await verifyIdToken(await signWith({ exp: now - 1 }), [rsaJwk], expected)).toBeNull();
		expect(await verifyIdToken(await signWith({ iat: now + 1000 }), [rsaJwk], expected)).toBeNull();
		expect(await verifyIdToken(await signWith({ nbf: now + 1000 }), [rsaJwk], expected)).toBeNull();
		expect(await verifyIdToken(await signWith({ nonce: "wrong-nonce" }), [rsaJwk], expected)).toBeNull();
		expect(await verifyIdToken(await signWith({ iss: "https://other.example.test" }), [rsaJwk], expected)).toBeNull();
		expect(await verifyIdToken(await signWith({ aud: "other-client" }), [rsaJwk], expected)).toBeNull();
		expect(await verifyIdToken(await signWith({ sub: "" }), [rsaJwk], expected)).toBeNull();
		expect(await verifyIdToken(await signWith({ aud: ["other", "agentguard-client"], azp: "agentguard-client" }), [rsaJwk], expected)).toMatchObject({ sub: "subject-123" });
		expect(await verifyIdToken(await signWith({ aud: ["other", "agentguard-client"] }), [rsaJwk], expected)).toBeNull();
		expect(await verifyIdToken(await signWith({ aud: ["other", "agentguard-client"], azp: "other" }), [rsaJwk], expected)).toBeNull();
		expect(await verifyIdToken(await signWith({ aud: ["agentguard-client", 42], azp: "agentguard-client" }), [rsaJwk], expected)).toBeNull();
		expect(await verifyIdToken(await signWith({ azp: "other" }), [rsaJwk], expected)).toBeNull();
		expect(await verifyIdToken("x".repeat(128 * 1024 + 1), [rsaJwk], expected)).toBeNull();
		expect(await verifyIdToken("not-a-jwt", [rsaJwk], expected)).toBeNull();
	});
});

describe("SSO configuration and OIDC login flow", () => {
	it("completes discovery, state/nonce binding, PKCE exchange, provisioning, linking, and tenant authorization", async () => {
		const test = createTestEnv();
		try {
			const owner = await seedUser(test.db, { email: "sso-owner@example.test" });
			const analyst = await seedUser(test.db, { email: "sso-analyst@example.test" });
			const otherOwner = await seedUser(test.db, { email: "sso-other@example.test" });
			const org = seedOrganization(test.db, { name: "SSO Org" });
			const otherOrg = seedOrganization(test.db, { name: "Other SSO Org" });
			seedMembership(test.db, org.id, owner.id, "owner");
			seedMembership(test.db, org.id, analyst.id, "analyst");
			seedMembership(test.db, otherOrg.id, otherOwner.id, "owner");
			const ownerSession = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "sso-owner-session" });
			const analystSession = await seedSession(test.db, { userId: analyst.id, organizationId: org.id, token: "sso-analyst-session" });
			const otherSession = await seedSession(test.db, { userId: otherOwner.id, organizationId: otherOrg.id, token: "sso-other-session" });
			const call = (session: { token: string; csrf: string }, path: string, body?: unknown, method?: string) =>
				handlePlatformRequest(apiRequest(path, { session, method, body }), test.env, test.ctx as never);

			const { rsa, rsaJwk } = await generateKeys();
			const provider = "https://idp.example.test";
			let currentNonce = "";
			let currentClaims: Record<string, unknown> = {};
			let tokenRequestCount = 0;
			const discovery = {
				issuer: provider,
				authorization_endpoint: `${provider}/authorize`,
				token_endpoint: `${provider}/token`,
				jwks_uri: `${provider}/jwks`
			};
			const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				const url = String(input);
				if (url === `${provider}/.well-known/openid-configuration`) return jsonResponse(discovery);
				if (url === `${provider}/token`) {
					tokenRequestCount++;
					expect(init?.method).toBe("POST");
					const body = new URLSearchParams(String(init?.body));
					expect(body.get("grant_type")).toBe("authorization_code");
					expect(body.get("redirect_uri")).toBe(`${APP_ORIGIN}/api/auth/sso/callback`);
					const token = await signJwt({ iss: provider, aud: "agentguard-client", iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 600, nonce: currentNonce, ...currentClaims }, rsa.privateKey, { alg: "RS256", kid: "rsa-1" }, RSA_ALGORITHM);
					return jsonResponse({ id_token: token });
				}
				if (url === `${provider}/jwks`) return jsonResponse({ keys: [rsaJwk] });
				throw new Error(`Unexpected fetch ${url}`);
			});
			vi.stubGlobal("fetch", fetchMock);

			expect((await call(analystSession, `/api/orgs/${org.id}/sso`, { providerName: "Test", issuer: provider, clientId: "agentguard-client", clientSecret: "super-secret-client" }, "PUT")).status).toBe(403);
			expect((await call(otherSession, `/api/orgs/${org.id}/sso`, { providerName: "Test", issuer: provider, clientId: "agentguard-client", clientSecret: "super-secret-client" }, "PUT")).status).toBe(404);
			expect((await call(ownerSession, `/api/orgs/${org.id}/sso`, { providerName: "Test", issuer: "http://idp.example.test", clientId: "agentguard-client", clientSecret: "super-secret-client" }, "PUT")).status).toBe(400);
			expect((await call(ownerSession, `/api/orgs/${org.id}/sso`, { providerName: "Test", issuer: "https://10.0.0.1", clientId: "agentguard-client", clientSecret: "super-secret-client" }, "PUT")).status).toBe(400);
			expect((await call(ownerSession, `/api/orgs/${org.id}/sso`, { providerName: "Test", issuer: provider, clientId: "agentguard-client" }, "PUT")).status).toBe(400);
			expect((await call(ownerSession, `/api/orgs/${org.id}/sso`, { providerName: "Test", issuer: provider, clientId: "agentguard-client", clientSecret: "super-secret-client", defaultRole: "owner" }, "PUT")).status).toBe(400);
			const configured = await call(ownerSession, `/api/orgs/${org.id}/sso`, {
				providerName: "Test IdP",
				issuer: `${provider}/`,
				clientId: "agentguard-client",
				clientSecret: "super-secret-client",
				scopes: "openid profile email",
				enabled: true,
				autoProvision: true,
				defaultRole: "analyst"
			}, "PUT");
			expect(configured.status).toBe(200);
			const configuredBody = await configured.json() as { configured: boolean; config: Record<string, unknown> };
			expect(configuredBody).toMatchObject({ configured: true, config: { providerName: "Test IdP", issuer: provider, clientId: "agentguard-client", enabled: true, autoProvision: true, defaultRole: "analyst", hasClientSecret: true } });
			expect(JSON.stringify(configuredBody)).not.toContain("super-secret-client");
			const stored = test.db.query<Record<string, unknown>>("SELECT * FROM organization_sso_configs WHERE organization_id = ?", org.id)[0];
			expect(JSON.stringify(stored)).not.toContain("super-secret-client");

			const beginSso = async (email: string, sub: string, overrides: Record<string, unknown> = {}) => {
				const start = await handlePlatformRequest(apiRequest(`/api/auth/sso/start?organizationId=${org.id}`), test.env, test.ctx as never);
				expect(start.status).toBe(302);
				const oidcCookie = start.headers.get("set-cookie") ?? "";
				expect(oidcCookie).toContain("HttpOnly");
				expect(oidcCookie).toContain("Secure");
				expect(oidcCookie).toContain("SameSite=Lax");
				expect(oidcCookie).not.toContain("SameSite=Strict");
				const location = new URL(start.headers.get("location") ?? "");
				expect(location.origin + location.pathname).toBe(`${provider}/authorize`);
				expect(location.searchParams.get("response_type")).toBe("code");
				expect(location.searchParams.get("client_id")).toBe("agentguard-client");
				expect(location.searchParams.get("redirect_uri")).toBe(`${APP_ORIGIN}/api/auth/sso/callback`);
				expect(location.searchParams.get("code_challenge_method")).toBe("S256");
				expect(location.searchParams.get("code_challenge")).toMatch(/^[A-Za-z0-9_-]{43}$/);
				const state = location.searchParams.get("state") ?? "";
				const nonce = location.searchParams.get("nonce") ?? "";
				const binding = cookieValue(start, "__Host-agentguard_oidc");
				expect(state.length).toBeGreaterThanOrEqual(32);
				expect(nonce.length).toBeGreaterThanOrEqual(24);
				expect(binding.length).toBeGreaterThanOrEqual(32);
				currentNonce = nonce;
				currentClaims = { sub, email, email_verified: true, name: "SSO Person", ...overrides };
				return { state, nonce, binding };
			};
			const submitCallback = (state: string, binding: string | null, code = "auth-code") => handlePlatformRequest(apiRequest(`/api/auth/sso/callback?state=${encodeURIComponent(state)}&code=${code}`, {
				headers: binding ? { Cookie: `__Host-agentguard_oidc=${binding}` } : {}
			}), test.env, test.ctx as never);

			// First login auto-provisions a user with the configured default role.
			const first = await beginSso("new-sso-user@example.test", "subject-auto");
			expect((await submitCallback(first.state, null)).status).toBe(400);
			expect((await submitCallback(first.state, "wrong-browser-binding")).status).toBe(400);
			const completed = await submitCallback(first.state, first.binding);
			expect(completed.status).toBe(302);
			expect(completed.headers.get("location")).toBe(`${APP_ORIGIN}/`);
			expect(cookieValue(completed, "__Host-agentguard_session")).not.toBe("");
			const newUser = test.db.query<{ id: string; email: string; display_name: string }>("SELECT id, email, display_name FROM users WHERE email = ?", "new-sso-user@example.test")[0];
			expect(newUser.display_name).toBe("SSO Person");
			expect(test.db.query<{ role: string }>("SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?", org.id, newUser.id)[0].role).toBe("analyst");
			expect(test.db.query("SELECT COUNT(*) AS count FROM sso_identities WHERE organization_id = ? AND user_id = ? AND issuer = ? AND subject = ?", org.id, newUser.id, provider, "subject-auto")[0].count).toBe(1);
			expect(test.db.query<{ protocol: string; issuer: string }>(
				"SELECT sam.protocol, sam.issuer FROM session_auth_methods sam JOIN sessions s ON s.id = sam.session_id WHERE s.user_id = ? AND sam.organization_id = ?",
				newUser.id, org.id
			)).toEqual([{ protocol: "oidc", issuer: provider }]);
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'sso.login'", org.id)[0].count).toBe(1);
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'member.sso_provisioned'", org.id)[0].count).toBe(1);
			expect(tokenRequestCount).toBe(1);

			// State is single-use.
			expect((await submitCallback(first.state, first.binding)).status).toBe(400);

			// Nonce mismatch is rejected; expired state is rejected.
			const badNonce = await beginSso("bad-nonce@example.test", "subject-bad-nonce", { nonce: "not-the-nonce" });
			expect((await submitCallback(badNonce.state, badNonce.binding)).status).toBe(400);
			expect(test.db.query("SELECT COUNT(*) AS count FROM users WHERE email = ?", "bad-nonce@example.test")[0].count).toBe(0);
			const expired = await beginSso("expired@example.test", "subject-expired");
			test.db.execute("UPDATE oidc_login_states SET expires_at = ? WHERE state_hash = ?", Math.floor(Date.now() / 1000) - 10, await sha256(expired.state));
			expect((await submitCallback(expired.state, expired.binding)).status).toBe(400);

			// Unverified email is rejected.
			const unverified = await beginSso("unverified@example.test", "subject-unverified", { email_verified: false });
			expect((await submitCallback(unverified.state, unverified.binding)).status).toBe(403);

			// An existing account is linked instead of duplicated.
			const existing = await seedUser(test.db, { email: "link-sso@example.test", name: "Existing Person" });
			const linked = await beginSso("link-sso@example.test", "subject-link");
			const linkedResponse = await submitCallback(linked.state, linked.binding);
			expect(linkedResponse.status).toBe(302);
			expect(test.db.query("SELECT COUNT(*) AS count FROM users WHERE email = ?", "link-sso@example.test")[0].count).toBe(1);
			expect(test.db.query<{ user_id: string }>("SELECT user_id FROM sso_identities WHERE issuer = ? AND subject = ?", provider, "subject-link")[0].user_id).toBe(existing.id);
			expect(test.db.query<{ role: string }>("SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?", org.id, existing.id)[0].role).toBe("analyst");
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'sso.identity_linked'", org.id)[0].count).toBe(1);

			// Disabled linked accounts are rejected.
			test.db.execute("UPDATE users SET disabled_at = ? WHERE id = ?", Math.floor(Date.now() / 1000), existing.id);
			const disabled = await beginSso("link-sso@example.test", "subject-link");
			expect((await submitCallback(disabled.state, disabled.binding)).status).toBe(403);

			// Without auto-provisioning or an invitation, unknown users are denied.
			const noAuto = await call(ownerSession, `/api/orgs/${org.id}/sso`, {
				providerName: "Test IdP",
				issuer: provider,
				clientId: "agentguard-client",
				enabled: true,
				autoProvision: false,
				defaultRole: "viewer"
			}, "PUT");
			expect(noAuto.status).toBe(200);
			const denied = await beginSso("denied-sso@example.test", "subject-denied");
			expect((await submitCallback(denied.state, denied.binding)).status).toBe(403);
			expect(test.db.query("SELECT COUNT(*) AS count FROM users WHERE email = ?", "denied-sso@example.test")[0].count).toBe(0);

			// Status does not expose secrets; disabling SSO removes the configuration.
			const statusResponse = await call(ownerSession, `/api/orgs/${org.id}/sso`);
			expect(statusResponse.status).toBe(200);
			const statusText = await statusResponse.text();
			expect(statusText).not.toContain("super-secret-client");
			expect(JSON.parse(statusText)).toMatchObject({ configured: true, config: { hasClientSecret: true } });
			expect((await call(ownerSession, `/api/orgs/${org.id}/sso`, {}, "DELETE")).status).toBe(400);
			expect((await call(analystSession, `/api/orgs/${org.id}/sso`, { confirm: true }, "DELETE")).status).toBe(403);
			expect((await call(ownerSession, `/api/orgs/${org.id}/sso`, { confirm: true }, "DELETE")).status).toBe(200);
			const startAfterDisable = await handlePlatformRequest(apiRequest(`/api/auth/sso/start?organizationId=${org.id}`), test.env, test.ctx as never);
			expect(startAfterDisable.status).toBe(404);
			expect(test.db.query("SELECT COUNT(*) AS count FROM oidc_login_states WHERE organization_id = ?", org.id)[0].count).toBe(0);
		} finally {
			test.cleanup();
		}
	});
});


describe("OIDC response size bounds", () => {
	it("rejects oversized discovery responses before parsing", async () => {
		const fetchMock = vi.fn(async () => new Response("{}", {
			headers: { "content-type": "application/json", "content-length": String(512 * 1024 + 1) }
		}));
		vi.stubGlobal("fetch", fetchMock);
		expect(await discoverOidc("https://idp.example.test")).toBeNull();
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});
});
