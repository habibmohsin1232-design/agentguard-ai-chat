import { fetchJwks, verifyCloudflareAccessToken } from "./oidc";
import { configuredIssuer } from "./oidc";
import type { Env } from "./types";

const ACCESS_JWKS_CACHE_MS = 5 * 60 * 1000;
const ACCESS_TOKEN_MAX_BYTES = 32 * 1024;

interface CachedAccessKeys {
	keys: Awaited<ReturnType<typeof fetchJwks>> extends (infer T)[] | null ? T[] : never;
	expiresAt: number;
}

const jwksCache = new Map<string, CachedAccessKeys>();

function accessResponse(status: number, message: string): Response {
	return new Response(message, {
		status,
		headers: {
			"Content-Type": "text/plain; charset=utf-8",
			"Cache-Control": "no-store",
			"X-Content-Type-Options": "nosniff"
		}
	});
}

function normalizeTeamIssuer(value: string): string | null {
	if (!value || value.length > 512) return null;
	try {
		const url = new URL(value);
		if (
			url.protocol !== "https:" ||
			url.username ||
			url.password ||
			url.pathname !== "/" ||
			url.search ||
			url.hash
		) return null;
		return configuredIssuer(url.origin);
	} catch {
		return null;
	}
}

async function loadAccessKeys(issuer: string, refresh = false): Promise<CachedAccessKeys | null> {
	const now = Date.now();
	const cached = jwksCache.get(issuer);
	if (!refresh && cached && cached.expiresAt > now) return cached;
	try {
		const keys = await fetchJwks(`${issuer}/cdn-cgi/access/certs`);
		if (!keys?.length || !keys.some(key => key.kty === "RSA" && (key.alg === undefined || key.alg === "RS256"))) return null;
		const entry: CachedAccessKeys = { keys, expiresAt: now + ACCESS_JWKS_CACHE_MS };
		jwksCache.set(issuer, entry);
		if (jwksCache.size > 8) {
			const oldest = jwksCache.keys().next().value;
			if (oldest) jwksCache.delete(oldest);
		}
		return entry;
	} catch {
		return null;
	}
}

/**
 * Enforce Cloudflare Access at the Worker boundary.
 * Local development is allowed when all Access settings are absent; production
 * must set CF_ACCESS_REQUIRED=true and provide the team domain and AUD tag.
 */
export async function verifyCloudflareAccessRequest(request: Request, env: Env): Promise<Response | null> {
	const requiredSetting = env.CF_ACCESS_REQUIRED?.trim().toLowerCase() ?? "";
	if (requiredSetting && requiredSetting !== "true" && requiredSetting !== "false") {
		return accessResponse(503, "Cloudflare Access configuration is invalid.");
	}
	const required = requiredSetting === "true";
	const teamDomain = env.CF_ACCESS_TEAM_DOMAIN?.trim() ?? "";
	const audience = env.CF_ACCESS_AUD?.trim() ?? "";

	if (!teamDomain && !audience && !required) return null;

	const issuer = normalizeTeamIssuer(teamDomain);
	if (!issuer || !audience || audience.length > 2048) {
		return accessResponse(503, "Cloudflare Access is required but its team domain or audience is not configured.");
	}

	const token = request.headers.get("Cf-Access-Jwt-Assertion");
	if (!token || token.length > ACCESS_TOKEN_MAX_BYTES) {
		return accessResponse(403, "A valid Cloudflare Access token is required.");
	}

	let keys = await loadAccessKeys(issuer);
	if (!keys) return accessResponse(503, "Cloudflare Access signing keys are temporarily unavailable.");

	let claims = await verifyCloudflareAccessToken(token, keys.keys, { issuer, audience });
	if (!claims) {
		// Refresh only when the token names a key that is absent from the cache.
		// Invalid signatures/claims must not let unauthenticated clients force
		// an outbound JWKS request on every rejected request.
		let tokenKid: string | null = null;
		try {
			const headerSegment = token.split(".", 1)[0];
			const normalized = headerSegment.replaceAll("-", "+").replaceAll("_", "/");
			const decoded = atob(normalized + "=".repeat((4 - (normalized.length % 4)) % 4));
			const header: unknown = JSON.parse(decoded);
			if (typeof header === "object" && header !== null && "kid" in header &&
				typeof (header as { kid?: unknown }).kid === "string") {
				tokenKid = (header as { kid: string }).kid;
			}
		} catch {
			tokenKid = null;
		}
		const keyMissing = Boolean(tokenKid && !keys.keys.some(key => key.kid === tokenKid));
		if (keyMissing) {
			keys = await loadAccessKeys(issuer, true);
			if (!keys) return accessResponse(503, "Cloudflare Access signing keys are temporarily unavailable.");
			claims = await verifyCloudflareAccessToken(token, keys.keys, { issuer, audience });
		}
	}
	return claims ? null : accessResponse(403, "The Cloudflare Access token is invalid or expired.");
}
