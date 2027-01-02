import { isRecord, type JsonRecord } from "./http";
import { constantTimeEqual, randomToken, sha256, toBase64Url } from "./security";

export interface OidcDiscovery {
	issuer: string;
	authorization_endpoint: string;
	token_endpoint: string;
	jwks_uri: string;
}

export interface PkcePair {
	verifier: string;
	challenge: string;
}

export interface OidcClaims {
	iss: string;
	sub: string;
	aud: string | string[];
	exp: number;
	iat: number;
	nonce?: string;
	email?: string;
	email_verified?: boolean | string;
	name?: string;
	preferred_username?: string;
}

const OIDC_TIMEOUT_MS = 8000;
const OIDC_MAX_BYTES = 512 * 1024;

const OIDC_PRIVATE_SUFFIXES = [".localhost", ".local", ".internal", ".home.arpa"];

function isPublicHttpsHostname(hostnameValue: string): boolean {
	const hostname = hostnameValue.toLowerCase().replace(/^\[|\]$/g, "");
	if (!hostname || hostname.endsWith(".") || hostname === "localhost" || hostname === "local" || hostname === "internal") return false;
	if (OIDC_PRIVATE_SUFFIXES.some(suffix => hostname === suffix.slice(1) || hostname.endsWith(suffix))) return false;
	if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname)) {
		const octets = hostname.split(".").map(Number);
		if (octets.some(octet => !Number.isInteger(octet) || octet < 0 || octet > 255)) return false;
		const [a, b] = octets;
		if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
		if (a === 169 && b === 254) return false;
		if (a === 172 && b >= 16 && b <= 31) return false;
		if (a === 192 && b === 168) return false;
		if (a === 100 && b >= 64 && b <= 127) return false;
	}
	if (hostname.includes(":")) {
		if (hostname === "::1" || hostname === "::" || /^f[cd]/i.test(hostname) || /^fe[89ab]/i.test(hostname) || hostname.startsWith("::ffff:")) return false;
	}
	if (!hostname.includes(".") && !hostname.includes(":")) return false;
	return true;
}

function validHttpsUrl(value: unknown, allowQuery = false): string | null {
	if (typeof value !== "string") return null;
	const trimmed = value.trim();
	if (!trimmed || trimmed.length > 2048) return null;
	try {
		const url = new URL(trimmed);
		if (url.protocol !== "https:" || url.username || url.password || url.hash) return null;
		if (!allowQuery && url.search) return null;
		if (!isPublicHttpsHostname(url.hostname)) return null;
		return url.toString();
	} catch {
		return null;
	}
}

export function configuredIssuer(value: unknown): string | null {
	const url = validHttpsUrl(value);
	if (!url) return null;
	const parsed = new URL(url);
	const issuer = `${parsed.origin}${parsed.pathname.replace(/\/+$/g, "")}`;
	return issuer.length <= 2048 ? issuer : null;
}

async function readResponseTextLimited(response: Response, maxBytes: number): Promise<string | null> {
	const declaredLength = Number(response.headers.get("content-length"));
	if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
		await response.body?.cancel().catch(() => undefined);
		return null;
	}
	if (!response.body) return "";
	const reader = response.body.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	try {
		while (true) {
			const { done, value } = await reader.read();
			if (done) break;
			if (!value) continue;
			total += value.byteLength;
			if (total > maxBytes) {
				await reader.cancel().catch(() => undefined);
				return null;
			}
			chunks.push(value);
		}
	} finally {
		reader.releaseLock();
	}
	const bytes = new Uint8Array(total);
	let offset = 0;
	for (const chunk of chunks) {
		bytes.set(chunk, offset);
		offset += chunk.byteLength;
	}
	try {
		return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
	} catch {
		return null;
	}
}

async function fetchJsonLimited(url: string, init?: RequestInit): Promise<{ ok: boolean; status: number; body: JsonRecord | null }> {
	const controller = new AbortController();
	const timeout = setTimeout(() => controller.abort(), OIDC_TIMEOUT_MS);
	try {
		const response = await fetch(url, {
			...init,
			redirect: "error",
			signal: controller.signal,
			headers: { Accept: "application/json", ...(init?.headers ?? {}) }
		});
		const text = await readResponseTextLimited(response, OIDC_MAX_BYTES);
		if (text === null) return { ok: false, status: 502, body: null };
		let parsed: unknown = null;
		try { parsed = JSON.parse(text); } catch { parsed = null; }
		return { ok: response.ok, status: response.status, body: isRecord(parsed) ? parsed : null };
	} catch {
		return { ok: false, status: 0, body: null };
	} finally {
		clearTimeout(timeout);
	}
}

export async function discoverOidc(issuerValue: string): Promise<OidcDiscovery | null> {
	const issuer = configuredIssuer(issuerValue);
	if (!issuer) return null;
	const result = await fetchJsonLimited(`${issuer}/.well-known/openid-configuration`);
	if (!result.ok || !result.body) return null;
	const document = result.body;
	if (configuredIssuer(document.issuer) !== issuer) return null;
	const authorizationEndpoint = validHttpsUrl(document.authorization_endpoint, true);
	const tokenEndpoint = validHttpsUrl(document.token_endpoint);
	const jwksUri = validHttpsUrl(document.jwks_uri);
	if (!authorizationEndpoint || !tokenEndpoint || !jwksUri) return null;
	return {
		issuer,
		authorization_endpoint: new URL(authorizationEndpoint).toString(),
		token_endpoint: tokenEndpoint,
		jwks_uri: jwksUri
	};
}

export async function createPkcePair(): Promise<PkcePair> {
	const verifier = randomToken(48);
	const challenge = toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
	return { verifier, challenge };
}

export async function exchangeOidcCode(
	discovery: OidcDiscovery,
	options: { code: string; verifier: string; redirectUri: string; clientId: string; clientSecret: string }
): Promise<string | null> {
	const body = new URLSearchParams({
		grant_type: "authorization_code",
		code: options.code,
		redirect_uri: options.redirectUri,
		code_verifier: options.verifier
	});
	let basic: string;
	try {
		basic = btoa(`${options.clientId}:${options.clientSecret}`);
	} catch {
		return null;
	}
	const result = await fetchJsonLimited(discovery.token_endpoint, {
		method: "POST",
		headers: {
			Authorization: `Basic ${basic}`,
			"Content-Type": "application/x-www-form-urlencoded"
		},
		body: body.toString()
	});
	if (!result.ok || !result.body || typeof result.body.id_token !== "string") return null;
	return result.body.id_token.length <= 128 * 1024 ? result.body.id_token : null;
}

function decodeJsonSegment(segment: string): JsonRecord | null {
	try {
		const bytes = Uint8Array.from(atob(segment.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - (segment.length % 4)) % 4)), char => char.charCodeAt(0));
		const parsed: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
		return isRecord(parsed) ? parsed : null;
	} catch {
		return null;
	}
}

function decodeBytesSegment(segment: string): Uint8Array | null {
	try {
		return Uint8Array.from(atob(segment.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - (segment.length % 4)) % 4)), char => char.charCodeAt(0));
	} catch {
		return null;
	}
}

export async function fetchJwks(jwksUri: string): Promise<JsonRecord[] | null> {
	const url = validHttpsUrl(jwksUri);
	if (!url) return null;
	const result = await fetchJsonLimited(url);
	if (!result.ok || !result.body || !Array.isArray(result.body.keys) || result.body.keys.length > 100) return null;
	const keys = result.body.keys.filter(isRecord);
	return keys.length === result.body.keys.length ? keys : null;
}

export async function verifyIdToken(
	idToken: string,
	jwks: JsonRecord[],
	expected: { issuer: string; clientId: string; nonce: string; now?: number }
): Promise<OidcClaims | null> {
	if (typeof idToken !== "string" || idToken.length === 0 || idToken.length > 128 * 1024) return null;
	const parts = idToken.split(".");
	if (parts.length !== 3) return null;
	const header = decodeJsonSegment(parts[0]);
	const claims = decodeJsonSegment(parts[1]);
	const signature = decodeBytesSegment(parts[2]);
	if (!header || !claims || !signature) return null;
	const alg = header.alg;
	if (alg !== "RS256" && alg !== "RS384" && alg !== "RS512" && alg !== "ES256") return null;
	const kid = typeof header.kid === "string" ? header.kid : null;
	const candidateKeys = jwks.filter(key => {
		if (kid && key.kid !== kid) return false;
		if (alg.startsWith("RS") && key.kty !== "RSA") return false;
		if (alg === "ES256" && (key.kty !== "EC" || key.crv !== "P-256")) return false;
		if (key.use !== undefined && key.use !== "sig") return false;
		if (key.alg !== undefined && key.alg !== alg) return false;
		return true;
	});
	if (candidateKeys.length !== 1) return null;
	let verified = false;
	for (const jwk of candidateKeys) {
		try {
			const hash = alg === "RS384" ? "SHA-384" : alg === "RS512" ? "SHA-512" : "SHA-256";
			const algorithm = alg.startsWith("RS")
				? { name: "RSASSA-PKCS1-v1_5", hash }
				: { name: "ECDSA", hash };
			const importAlgorithm = alg === "ES256" ? { name: "ECDSA", namedCurve: "P-256" } : algorithm;
			const key = await crypto.subtle.importKey("jwk", jwk as unknown as JsonWebKey, importAlgorithm, false, ["verify"]);
			verified = await crypto.subtle.verify(algorithm, key, signature, new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
			if (verified) break;
		} catch {
			verified = false;
		}
	}
	if (!verified) return null;
	const now = expected.now ?? Math.floor(Date.now() / 1000);
	if (configuredIssuer(claims.iss) !== configuredIssuer(expected.issuer)) return null;
	const audience = typeof claims.aud === "string"
		? [claims.aud]
		: Array.isArray(claims.aud) && claims.aud.length > 0 && claims.aud.length <= 10 && claims.aud.every(item => typeof item === "string" && item.length > 0 && item.length <= 2048)
			? claims.aud as string[]
			: [];
	if (!audience.length || !audience.includes(expected.clientId)) return null;
	if (audience.length > 1 && claims.azp !== expected.clientId) return null;
	if (claims.azp !== undefined && claims.azp !== expected.clientId) return null;
	if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp) || claims.exp <= now) return null;
	if (typeof claims.iat !== "number" || !Number.isFinite(claims.iat) || claims.iat > now + 300) return null;
	if (claims.nbf !== undefined && (typeof claims.nbf !== "number" || !Number.isFinite(claims.nbf) || claims.nbf > now + 60)) return null;
	if (typeof claims.nonce !== "string" || !expected.nonce || !constantTimeEqual(new TextEncoder().encode(claims.nonce), new TextEncoder().encode(expected.nonce))) return null;
	if (typeof claims.sub !== "string" || !claims.sub.trim() || claims.sub.length > 255) return null;
	return {
		iss: String(claims.iss),
		sub: claims.sub,
		aud: claims.aud as string | string[],
		exp: claims.exp,
		iat: claims.iat,
		nonce: claims.nonce,
		email: typeof claims.email === "string" ? claims.email : undefined,
		email_verified: claims.email_verified as boolean | string | undefined,
		name: typeof claims.name === "string" ? claims.name : undefined,
		preferred_username: typeof claims.preferred_username === "string" ? claims.preferred_username : undefined
	};
}


export interface CloudflareAccessClaims {
	iss: string;
	sub: string;
	aud: string | string[];
	exp: number;
	nbf?: number;
	iat?: number;
	email?: string;
}

/**
 * Verify a Cloudflare Access application JWT (RS256 only).
 * The caller supplies keys fetched from the trusted team's /cdn-cgi/access/certs endpoint.
 */
export async function verifyCloudflareAccessToken(
	token: string,
	jwks: JsonRecord[],
	expected: { issuer: string; audience: string; now?: number }
): Promise<CloudflareAccessClaims | null> {
	if (typeof token !== "string" || token.length === 0 || token.length > 32 * 1024) return null;
	if (!expected.issuer || !expected.audience || expected.audience.length > 2048) return null;

	const parts = token.split(".");
	if (parts.length !== 3 || parts.some(part => !part || part.length > 24 * 1024)) return null;
	const header = decodeJsonSegment(parts[0]);
	const claims = decodeJsonSegment(parts[1]);
	const signature = decodeBytesSegment(parts[2]);
	if (!header || !claims || !signature) return null;
	if (header.alg !== "RS256" || (header.typ !== undefined && header.typ !== "JWT") || header.crit !== undefined) return null;
	const kid = typeof header.kid === "string" && header.kid.length > 0 && header.kid.length <= 255 ? header.kid : null;
	if (!kid) return null;

	const candidateKeys = jwks.filter(key => {
		if (key.kty !== "RSA" || key.kid !== kid) return false;
		if (key.use !== undefined && key.use !== "sig") return false;
		if (key.alg !== undefined && key.alg !== "RS256") return false;
		if (key.key_ops !== undefined && (!Array.isArray(key.key_ops) || !key.key_ops.includes("verify"))) return false;
		return typeof key.n === "string" && typeof key.e === "string";
	});
	if (candidateKeys.length !== 1) return null;

	let signatureValid = false;
	try {
		const key = await crypto.subtle.importKey(
			"jwk",
			candidateKeys[0] as unknown as JsonWebKey,
			{ name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
			false,
			["verify"]
		);
		signatureValid = await crypto.subtle.verify(
			"RSASSA-PKCS1-v1_5",
			key,
			signature,
			new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
		);
	} catch {
		return null;
	}
	if (!signatureValid) return null;

	const issuer = configuredIssuer(claims.iss);
	const expectedIssuer = configuredIssuer(expected.issuer);
	if (!issuer || !expectedIssuer || issuer !== expectedIssuer) return null;

	const audiences = typeof claims.aud === "string"
		? [claims.aud]
		: Array.isArray(claims.aud) && claims.aud.length > 0 && claims.aud.length <= 10 &&
			claims.aud.every(item => typeof item === "string" && item.length > 0 && item.length <= 2048)
			? claims.aud as string[]
			: [];
	if (!audiences.includes(expected.audience)) return null;

	const now = expected.now ?? Math.floor(Date.now() / 1000);
	if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp) || claims.exp <= now) return null;
	if (claims.nbf !== undefined && (typeof claims.nbf !== "number" || !Number.isFinite(claims.nbf) || claims.nbf > now + 60)) return null;
	if (claims.iat !== undefined && (typeof claims.iat !== "number" || !Number.isFinite(claims.iat) || claims.iat > now + 60)) return null;
	if (typeof claims.sub !== "string" || !claims.sub.trim() || claims.sub.length > 255) return null;

	return {
		iss: issuer,
		sub: claims.sub,
		aud: claims.aud as string | string[],
		exp: claims.exp,
		nbf: typeof claims.nbf === "number" ? claims.nbf : undefined,
		iat: typeof claims.iat === "number" ? claims.iat : undefined,
		email: typeof claims.email === "string" && claims.email.length <= 254 ? claims.email : undefined
	};
}

export async function stateHash(state: string): Promise<string> {
	return sha256(state);
}
