import type { Env, Role, SessionContext } from "./types";
import { asString, fail, json, nowSeconds, readJsonBody, type JsonRecord } from "./http";
import { randomToken, sha256 } from "./security";
import { recordAuditEvent } from "./audit";

export const API_KEY_SCOPE_MAP: Record<string, readonly string[]> = {
	"org:read": ["org:read"],
	"members:read": ["members:read"],
	"assess:read": ["assess:read"],
	"assess:create": ["assess:create"],
	"assess:manage": ["assess:manage"],
	"audit:read": ["audit:read"],
	"chat:use": ["chat:use"]
};

export const API_KEY_SCOPES = Object.keys(API_KEY_SCOPE_MAP);

export interface ApiKeyRow {
	id: string;
	organization_id: string;
	name: string;
	key_prefix: string;
	token_hash: string;
	scopes_json: string;
	created_by: string;
	created_at: number;
	expires_at: number;
	revoked_at: number | null;
	rotated_at: number | null;
	last_used_at: number | null;
}

export interface ApiKeyPrincipal {
	keyId: string;
	organizationId: string;
	name: string;
	scopes: string[];
	user: { id: string; email: string; name: string };
}

function generateKeyMaterial(): { token: string; prefix: string; hash: string } {
	const prefix = randomToken(6).slice(0, 8);
	const secret = randomToken(32);
	const token = `agk_${prefix}_${secret}`;
	return { token, prefix, hash: "" };
}

export async function createApiKeyMaterial(): Promise<{ token: string; prefix: string; tokenHash: string }> {
	const material = generateKeyMaterial();
	material.hash = await sha256(material.token);
	return { token: material.token, prefix: material.prefix, tokenHash: material.hash };
}

export function parseApiKeyScopes(jsonText: string): string[] {
	try {
		const parsed: unknown = JSON.parse(jsonText);
		if (!Array.isArray(parsed)) return [];
		return parsed.filter((item): item is string => typeof item === "string" && Object.prototype.hasOwnProperty.call(API_KEY_SCOPE_MAP, item));
	} catch {
		return [];
	}
}

export function apiKeyAllows(scopes: string[], permission: string): boolean {
	return scopes.some(scope => API_KEY_SCOPE_MAP[scope]?.includes(permission));
}

export async function authenticateApiKey(request: Request, env: Env): Promise<ApiKeyPrincipal | null> {
	const header = request.headers.get("authorization");
	if (!header || !header.startsWith("Bearer ")) return null;
	const token = header.slice(7).trim();
	if (!/^agk_[A-Za-z0-9_-]{1,20}_[A-Za-z0-9_-]{20,120}$/.test(token)) return null;
	const row = await env.DB.prepare(
		"SELECT k.id, k.organization_id, k.name, k.key_prefix, k.token_hash, k.scopes_json, k.created_by, k.created_at, k.expires_at, k.revoked_at, k.rotated_at, k.last_used_at, " +
		"u.email, u.display_name FROM api_keys k JOIN users u ON u.id = k.created_by WHERE k.token_hash = ? AND k.revoked_at IS NULL AND k.expires_at > ? AND u.disabled_at IS NULL"
	).bind(await sha256(token), nowSeconds()).first<ApiKeyRow & { email: string; display_name: string }>();
	if (!row) return null;
	await env.DB.prepare("UPDATE api_keys SET last_used_at = ? WHERE id = ?").bind(nowSeconds(), row.id).run();
	return {
		keyId: row.id,
		organizationId: row.organization_id,
		name: row.name,
		scopes: parseApiKeyScopes(row.scopes_json),
		user: { id: row.created_by, email: row.email, name: row.display_name }
	};
}

function publicKey(row: ApiKeyRow, now = nowSeconds()) {
	return {
		id: row.id,
		name: row.name,
		key_prefix: row.key_prefix,
		scopes: parseApiKeyScopes(row.scopes_json),
		created_by: row.created_by,
		created_at: row.created_at,
		expires_at: row.expires_at,
		revoked_at: row.revoked_at,
		rotated_at: row.rotated_at,
		last_used_at: row.last_used_at,
		status: row.revoked_at ? "revoked" : row.expires_at <= now ? "expired" : "active"
	};
}

export async function listApiKeys(env: Env, orgId: string): Promise<Response> {
	const rows = await env.DB.prepare(
		"SELECT id, organization_id, name, key_prefix, token_hash, scopes_json, created_by, created_at, expires_at, revoked_at, rotated_at, last_used_at FROM api_keys WHERE organization_id = ? ORDER BY created_at DESC LIMIT 100"
	).bind(orgId).all<ApiKeyRow>();
	return json({ apiKeys: rows.results.map(row => publicKey(row)), availableScopes: API_KEY_SCOPES });
}

function parseScopes(value: unknown): string[] | null {
	if (!Array.isArray(value) || value.length < 1 || value.length > API_KEY_SCOPES.length) return null;
	const scopes = [...new Set(value)];
	if (!scopes.every(scope => typeof scope === "string" && Object.prototype.hasOwnProperty.call(API_KEY_SCOPE_MAP, scope))) return null;
	return scopes as string[];
}

export async function createApiKey(env: Env, orgId: string, actor: SessionContext, input: JsonRecord): Promise<Response> {
	const name = asString(input.name, 100);
	const scopes = parseScopes(input.scopes);
	const expiresInDays = input.expiresInDays === undefined ? 90 : input.expiresInDays;
	if (!name || !scopes) return fail("A name and at least one valid API key scope are required", 400);
	if (typeof expiresInDays !== "number" || !Number.isInteger(expiresInDays) || expiresInDays < 1 || expiresInDays > 730) {
		return fail("expiresInDays must be an integer from 1 to 730", 400);
	}
	const material = await createApiKeyMaterial();
	const now = nowSeconds();
	const id = crypto.randomUUID();
	const expiresAt = now + expiresInDays * 86400;
	await env.DB.prepare(
		"INSERT INTO api_keys (id, organization_id, name, key_prefix, token_hash, scopes_json, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
	).bind(id, orgId, name, material.prefix, material.tokenHash, JSON.stringify(scopes), actor.user.id, now, expiresAt).run();
	await recordAuditEvent(env, orgId, actor.user.id, "api_key.created", { api_key_id: id, scopes, expires_at: expiresAt });
	return json({ apiKey: { id, name, key_prefix: material.prefix, scopes, created_at: now, expires_at: expiresAt, status: "active" }, token: material.token }, 201);
}

export async function rotateApiKey(env: Env, orgId: string, keyId: string, actor: SessionContext, input: JsonRecord): Promise<Response> {
	if (!keyId || keyId.length > 100) return fail("API key not found", 404);
	const existing = await env.DB.prepare(
		"SELECT id, organization_id, name, key_prefix, token_hash, scopes_json, created_by, created_at, expires_at, revoked_at, rotated_at, last_used_at FROM api_keys WHERE id = ? AND organization_id = ?"
	).bind(keyId, orgId).first<ApiKeyRow>();
	if (!existing) return fail("API key not found", 404);
	if (existing.revoked_at) return fail("Revoked API keys cannot be rotated", 409);
	const expiresInDays = input.expiresInDays === undefined ? 90 : input.expiresInDays;
	if (typeof expiresInDays !== "number" || !Number.isInteger(expiresInDays) || expiresInDays < 1 || expiresInDays > 730) {
		return fail("expiresInDays must be an integer from 1 to 730", 400);
	}
	const material = await createApiKeyMaterial();
	const now = nowSeconds();
	const expiresAt = now + expiresInDays * 86400;
	await env.DB.prepare(
		"UPDATE api_keys SET key_prefix = ?, token_hash = ?, rotated_at = ?, expires_at = ? WHERE id = ? AND organization_id = ? AND revoked_at IS NULL"
	).bind(material.prefix, material.tokenHash, now, expiresAt, keyId, orgId).run();
	await recordAuditEvent(env, orgId, actor.user.id, "api_key.rotated", { api_key_id: keyId, expires_at: expiresAt });
	return json({ apiKey: { id: keyId, name: existing.name, key_prefix: material.prefix, scopes: parseApiKeyScopes(existing.scopes_json), expires_at: expiresAt, rotated_at: now, status: "active" }, token: material.token });
}

export async function revokeApiKey(env: Env, orgId: string, keyId: string, actor: SessionContext, input: JsonRecord): Promise<Response> {
	if (!keyId || keyId.length > 100) return fail("API key not found", 404);
	if (input.confirm !== true) return fail("Confirmation is required", 400);
	const result = await env.DB.prepare(
		"UPDATE api_keys SET revoked_at = ? WHERE id = ? AND organization_id = ? AND revoked_at IS NULL"
	).bind(nowSeconds(), keyId, orgId).run();
	if ((result.meta.changes ?? 0) !== 1) return fail("API key not found", 404);
	await recordAuditEvent(env, orgId, actor.user.id, "api_key.revoked", { api_key_id: keyId });
	return json({ ok: true });
}
