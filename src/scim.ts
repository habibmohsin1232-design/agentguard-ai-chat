import type { Env } from "./types";
import { asString, fail, isRecord, json, nowSeconds, readJsonBody, type JsonRecord } from "./http";
import { hashPassword, randomToken, sha256, validEmail } from "./security";
import { recordAuditEvent } from "./audit";

const SCIM_CONTENT_TYPE = "application/scim+json; charset=utf-8";
const USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
const ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error";
const LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse";

function scimJson(data: unknown, status = 200, headers?: HeadersInit): Response {
	const resultHeaders = new Headers(headers);
	resultHeaders.set("Content-Type", SCIM_CONTENT_TYPE);
	resultHeaders.set("Cache-Control", "no-store");
	return new Response(JSON.stringify(data), { status, headers: resultHeaders });
}

function scimError(detail: string, status: number, scimType?: string): Response {
	return scimJson({
		schemas: [ERROR_SCHEMA],
		detail,
		status: String(status),
		...(scimType ? { scimType } : {})
	}, status);
}

export interface ScimTokenRow {
	id: string;
	organization_id: string;
	name: string;
	token_prefix: string;
	token_hash: string;
	role: "analyst" | "viewer";
	created_by: string;
	created_at: number;
	revoked_at: number | null;
	last_used_at: number | null;
}

export interface ScimAuth {
	tokenId: string;
	organizationId: string;
	role: "analyst" | "viewer";
}

export async function authenticateScimToken(request: Request, env: Env, orgId: string): Promise<ScimAuth | null> {
	const header = request.headers.get("authorization");
	if (!header || !header.startsWith("Bearer ")) return null;
	const token = header.slice(7).trim();
	if (!/^ags_[A-Za-z0-9_-]{1,20}_[A-Za-z0-9_-]{20,120}$/.test(token)) return null;
	const row = await env.DB.prepare(
		"SELECT id, organization_id, role FROM scim_tokens WHERE token_hash = ? AND organization_id = ? AND revoked_at IS NULL"
	).bind(await sha256(token), orgId).first<{ id: string; organization_id: string; role: "analyst" | "viewer" }>();
	if (!row) return null;
	await env.DB.prepare("UPDATE scim_tokens SET last_used_at = ? WHERE id = ?").bind(nowSeconds(), row.id).run();
	return { tokenId: row.id, organizationId: row.organization_id, role: row.role };
}

function publicScimToken(row: ScimTokenRow) {
	return {
		id: row.id,
		name: row.name,
		token_prefix: row.token_prefix,
		role: row.role,
		created_by: row.created_by,
		created_at: row.created_at,
		revoked_at: row.revoked_at,
		last_used_at: row.last_used_at,
		status: row.revoked_at ? "revoked" : "active"
	};
}

async function createScimTokenMaterial(): Promise<{ token: string; prefix: string; tokenHash: string }> {
	const prefix = randomToken(6).slice(0, 8);
	const token = `ags_${prefix}_${randomToken(32)}`;
	return { token, prefix, tokenHash: await sha256(token) };
}

export async function listScimTokens(env: Env, orgId: string): Promise<Response> {
	const rows = await env.DB.prepare(
		"SELECT id, organization_id, name, token_prefix, token_hash, role, created_by, created_at, revoked_at, last_used_at FROM scim_tokens WHERE organization_id = ? ORDER BY created_at DESC LIMIT 100"
	).bind(orgId).all<ScimTokenRow>();
	return json({ tokens: rows.results.map(publicScimToken) });
}

export async function createScimToken(env: Env, orgId: string, actorId: string, input: JsonRecord): Promise<Response> {
	const name = asString(input.name, 100);
	const role = input.role === undefined ? "viewer" : input.role;
	if (!name || (role !== "viewer" && role !== "analyst")) return fail("A name and role of viewer or analyst are required", 400);
	const material = await createScimTokenMaterial();
	const now = nowSeconds();
	const id = crypto.randomUUID();
	await env.DB.prepare(
		"INSERT INTO scim_tokens (id, organization_id, name, token_prefix, token_hash, role, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
	).bind(id, orgId, name, material.prefix, material.tokenHash, role, actorId, now).run();
	await recordAuditEvent(env, orgId, actorId, "scim.token_created", { token_id: id, role });
	return json({ token: { id, name, token_prefix: material.prefix, role, created_at: now, status: "active" }, value: material.token }, 201);
}

export async function revokeScimToken(env: Env, orgId: string, tokenId: string, actorId: string, input: JsonRecord): Promise<Response> {
	if (!tokenId || tokenId.length > 100) return fail("SCIM token not found", 404);
	if (input.confirm !== true) return fail("Confirmation is required", 400);
	const result = await env.DB.prepare(
		"UPDATE scim_tokens SET revoked_at = ? WHERE id = ? AND organization_id = ? AND revoked_at IS NULL"
	).bind(nowSeconds(), tokenId, orgId).run();
	if ((result.meta.changes ?? 0) !== 1) return fail("SCIM token not found", 404);
	await recordAuditEvent(env, orgId, actorId, "scim.token_revoked", { token_id: tokenId });
	return json({ ok: true });
}

interface ScimUserRow {
	organization_id: string;
	user_id: string;
	external_id: string | null;
	user_name: string;
	created_at: number;
	updated_at: number;
	email: string;
	display_name: string;
	role: string | null;
}

async function loadScimUser(env: Env, orgId: string, userId: string): Promise<ScimUserRow | null> {
	return env.DB.prepare(
		"SELECT s.organization_id, s.user_id, s.external_id, s.user_name, s.created_at, s.updated_at, u.email, u.display_name, m.role " +
		"FROM scim_identities s JOIN users u ON u.id = s.user_id LEFT JOIN organization_members m ON m.organization_id = s.organization_id AND m.user_id = s.user_id " +
		"WHERE s.organization_id = ? AND s.user_id = ?"
	).bind(orgId, userId).first<ScimUserRow>();
}

function scimUserResource(row: ScimUserRow, baseUrl: string) {
	const active = Boolean(row.role);
	return {
		schemas: [USER_SCHEMA],
		id: row.user_id,
		externalId: row.external_id ?? undefined,
		userName: row.user_name,
		name: { formatted: row.display_name },
		displayName: row.display_name,
		active,
		emails: [{ value: row.user_name, primary: true, type: "work" }],
		roles: row.role ? [{ value: row.role, primary: true }] : [],
		meta: {
			resourceType: "User",
			created: new Date(row.created_at * 1000).toISOString(),
			lastModified: new Date(row.updated_at * 1000).toISOString(),
			location: `${baseUrl}/Users/${encodeURIComponent(row.user_id)}`
		}
	};
}

function displayNameFrom(input: JsonRecord, email: string): string {
	const direct = asString(input.displayName, 100);
	if (direct) return direct;
	if (isRecord(input.name)) {
		const formatted = asString(input.name.formatted, 100);
		if (formatted) return formatted;
		const given = asString(input.name.givenName, 50) ?? "";
		const family = asString(input.name.familyName, 50) ?? "";
		const joined = `${given} ${family}`.trim();
		if (joined) return joined.slice(0, 100);
	}
	const local = email.split("@")[0]?.replace(/[^A-Za-z0-9._-]/g, "").slice(0, 100);
	return local || "SCIM User";
}

function scimBaseUrl(origin: string, orgId: string): string {
	return `${origin}/scim/v2/${encodeURIComponent(orgId)}`;
}

export async function handleScimRequest(request: Request, env: Env, pathname: string): Promise<Response> {
	const parts = pathname.split("/").filter(Boolean);
	if (parts[0] !== "scim" || parts[1] !== "v2" || !parts[2]) return fail("Not found", 404);
	const orgId = parts[2];
	const resource = parts[3] ?? "";
	const resourceId = parts[4] ?? "";
	const auth = await authenticateScimToken(request, env, orgId);
	if (!auth) return scimError("Authentication required", 401);
	const origin = new URL(request.url).origin;
	const baseUrl = scimBaseUrl(origin, orgId);

	if (resource === "ServiceProviderConfig" && request.method === "GET" && !resourceId) {
		return scimJson({
			schemas: ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
			patch: { supported: true },
			bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
			filter: { supported: true, maxResults: 200 },
			changePassword: { supported: false },
			sort: { supported: false },
			etag: { supported: false },
			authenticationSchemes: [{ type: "oauthbearertoken", name: "OAuth Bearer Token", description: "Organization-scoped SCIM bearer token" }]
		});
	}

	if (resource !== "Users") return scimError("Resource not found", 404);
	if (!resourceId && request.method === "GET") {
		const url = new URL(request.url);
		const startIndex = Math.min(Math.max(Number(url.searchParams.get("startIndex") ?? "1") || 1, 1), 1_000_000);
		const count = Math.min(Math.max(Number(url.searchParams.get("count") ?? "100") || 100, 0), 200);
		const filter = url.searchParams.get("filter");
		let filterEmail: string | null = null;
		if (filter) {
			const match = /^\s*userName\s+eq\s+"([^"]+)"\s*$/i.exec(filter);
			if (!match) return scimError("Unsupported filter", 400, "invalidFilter");
			filterEmail = match[1].trim().toLowerCase();
		}
		const where = filterEmail ? " AND s.user_name = ?" : "";
		const binding = filterEmail ? [orgId, filterEmail] : [orgId];
		const allRows = await env.DB.prepare(
			"SELECT s.organization_id, s.user_id, s.external_id, s.user_name, s.created_at, s.updated_at, u.email, u.display_name, m.role " +
			"FROM scim_identities s JOIN users u ON u.id = s.user_id LEFT JOIN organization_members m ON m.organization_id = s.organization_id AND m.user_id = s.user_id " +
			`WHERE s.organization_id = ?${where} ORDER BY s.created_at ASC, s.user_id ASC`
		).bind(...binding).all<ScimUserRow>();
		const total = allRows.results.length;
		const page = allRows.results.slice(startIndex - 1, startIndex - 1 + count);
		return scimJson({
			schemas: [LIST_SCHEMA],
			totalResults: total,
			startIndex,
			itemsPerPage: page.length,
			Resources: page.map(row => scimUserResource(row, baseUrl))
		});
	}

	if (!resourceId && request.method === "POST") {
		const input = await readJsonBody(request);
		if (input instanceof Response) return scimError("Invalid JSON body", 400);
		const rawEmail = typeof input.userName === "string" ? input.userName.trim().toLowerCase() : "";
		if (!validEmail(rawEmail)) return scimError("A valid userName email is required", 400, "invalidValue");
		const externalId = input.externalId === undefined || input.externalId === null ? null : asString(input.externalId, 255);
		if (input.externalId !== undefined && input.externalId !== null && !externalId) return scimError("externalId is invalid", 400, "invalidValue");
		const existingIdentity = await env.DB.prepare("SELECT user_id FROM scim_identities WHERE organization_id = ? AND user_name = ?").bind(orgId, rawEmail).first<{ user_id: string }>();
		if (existingIdentity) return scimError("A user with this userName already exists", 409, "uniqueness");
		if (externalId) {
			const external = await env.DB.prepare("SELECT user_id FROM scim_identities WHERE organization_id = ? AND external_id = ?").bind(orgId, externalId).first<{ user_id: string }>();
			if (external) return scimError("externalId already exists in this organization", 409, "uniqueness");
		}
		const now = nowSeconds();
		let userId: string;
		let created = false;
		const existingUser = await env.DB.prepare("SELECT id FROM users WHERE email = ?").bind(rawEmail).first<{ id: string }>();
		if (existingUser) {
			userId = existingUser.id;
			const existingMembership = await env.DB.prepare("SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?").bind(orgId, userId).first<{ role: string }>();
			if (existingMembership) return scimError("User is already a member of this organization", 409, "uniqueness");
			await env.DB.batch([
				env.DB.prepare("INSERT INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)").bind(orgId, userId, auth.role, now),
				env.DB.prepare("INSERT INTO scim_identities (organization_id, user_id, external_id, user_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)").bind(orgId, userId, externalId, rawEmail, now, now)
			]);
		} else {
			userId = crypto.randomUUID();
			const passwordHash = await hashPassword(randomToken(48));
			const displayName = displayNameFrom(input, rawEmail);
			await env.DB.batch([
				env.DB.prepare("INSERT INTO users (id, email, display_name, password_hash, created_at) VALUES (?, ?, ?, ?, ?)").bind(userId, rawEmail, displayName, passwordHash, now),
				env.DB.prepare("INSERT INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)").bind(orgId, userId, auth.role, now),
				env.DB.prepare("INSERT INTO scim_identities (organization_id, user_id, external_id, user_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)").bind(orgId, userId, externalId, rawEmail, now, now)
			]);
			created = true;
		}
		const row = await loadScimUser(env, orgId, userId);
		if (!row) return scimError("Unable to load provisioned user", 500);
		await recordAuditEvent(env, orgId, null, created ? "scim.user_created" : "scim.user_linked", { user_id: userId, role: auth.role });
		return scimJson(scimUserResource(row, baseUrl), 201, { Location: `${baseUrl}/Users/${encodeURIComponent(userId)}` });
	}

	if (!resourceId) return scimError("Method not allowed", 405);
	const current = await loadScimUser(env, orgId, resourceId);
	if (!current) return scimError("User not found", 404);

	if (request.method === "GET") return scimJson(scimUserResource(current, baseUrl));

	if (request.method === "DELETE") {
		if (current.role === "owner") return scimError("The organization owner cannot be removed by SCIM", 409, "mutability");
		const now = nowSeconds();
		const remaining = await env.DB.prepare(
			"SELECT COUNT(*) AS count FROM organization_members WHERE user_id = ? AND organization_id != ?"
		).bind(resourceId, orgId).first<{ count: number }>();
		await env.DB.batch([
			env.DB.prepare("DELETE FROM organization_members WHERE organization_id = ? AND user_id = ?").bind(orgId, resourceId),
			env.DB.prepare("DELETE FROM chat_conversations WHERE organization_id = ? AND user_id = ?").bind(orgId, resourceId),
			env.DB.prepare("DELETE FROM scim_identities WHERE organization_id = ? AND user_id = ?").bind(orgId, resourceId)
		]);
		if ((remaining?.count ?? 0) === 0) {
			await env.DB.prepare("UPDATE users SET disabled_at = ? WHERE id = ?").bind(now, resourceId).run();
		}
		await recordAuditEvent(env, orgId, null, "scim.user_deleted", { user_id: resourceId });
		return new Response(null, { status: 204 });
	}

	if (request.method === "PATCH" || request.method === "PUT") {
		const input = await readJsonBody(request);
		if (input instanceof Response) return scimError("Invalid JSON body", 400);
		const ops: Array<{ op: string; path: string; value: unknown }> = [];
		if (request.method === "PATCH") {
			if (!Array.isArray(input.Operations)) return scimError("Operations array is required", 400, "invalidSyntax");
			for (const item of input.Operations) {
				if (!isRecord(item) || typeof item.op !== "string") return scimError("Invalid patch operation", 400, "invalidSyntax");
				ops.push({ op: item.op.toLowerCase(), path: typeof item.path === "string" ? item.path : "", value: item.value });
			}
		} else {
			for (const key of ["active", "displayName", "externalId", "userName", "name"]) {
				if (Object.prototype.hasOwnProperty.call(input, key)) ops.push({ op: "replace", path: key, value: input[key] });
			}
		}
		let active = Boolean(current.role);
		let displayName = current.display_name;
		let externalId = current.external_id;
		let userName = current.user_name;
		let nameChanged = false;
		for (const operation of ops) {
			const path = operation.path.split(".")[0].toLowerCase();
			if (!path && isRecord(operation.value)) {
				if (Object.prototype.hasOwnProperty.call(operation.value, "active")) active = operation.value.active === true;
				if (Object.prototype.hasOwnProperty.call(operation.value, "displayName")) {
					const value = asString(operation.value.displayName, 100);
					if (!value) return scimError("displayName is invalid", 400, "invalidValue");
					displayName = value;
					nameChanged = true;
				}
				if (Object.prototype.hasOwnProperty.call(operation.value, "externalId")) {
					externalId = operation.value.externalId === null ? null : asString(operation.value.externalId, 255);
				}
				if (Object.prototype.hasOwnProperty.call(operation.value, "userName")) {
					if (typeof operation.value.userName !== "string" || !validEmail(operation.value.userName.trim())) return scimError("userName is invalid", 400, "invalidValue");
					userName = operation.value.userName.trim().toLowerCase();
					nameChanged = true;
				}
				continue;
			}
			if (path === "active") {
				if (typeof operation.value !== "boolean") return scimError("active must be a boolean", 400, "invalidValue");
				active = operation.value;
			} else if (path === "displayname" || path === "name") {
				const value = path === "name" && isRecord(operation.value)
					? displayNameFrom({ name: operation.value }, current.user_name)
					: asString(operation.value, 100);
				if (!value) return scimError("displayName is invalid", 400, "invalidValue");
				displayName = value;
				nameChanged = true;
			} else if (path === "externalid") {
				externalId = operation.value === null || operation.value === "" ? null : asString(operation.value, 255);
				if (operation.value !== null && operation.value !== "" && !externalId) return scimError("externalId is invalid", 400, "invalidValue");
			} else if (path === "username") {
				if (typeof operation.value !== "string" || !validEmail(operation.value.trim())) return scimError("userName is invalid", 400, "invalidValue");
				userName = operation.value.trim().toLowerCase();
				nameChanged = true;
			} else if (path !== "schemas") {
				return scimError("Unsupported patch path", 400, "invalidPath");
			}
		}
		if (userName !== current.user_name) {
			const conflict = await env.DB.prepare("SELECT id FROM users WHERE email = ? AND id != ?").bind(userName, resourceId).first<{ id: string }>();
			if (conflict) return scimError("email already exists", 409, "uniqueness");
			const unique = await env.DB.prepare("SELECT user_id FROM scim_identities WHERE organization_id = ? AND user_name = ? AND user_id != ?").bind(orgId, userName, resourceId).first<{ user_id: string }>();
			if (unique) return scimError("userName already exists", 409, "uniqueness");
			const memberships = await env.DB.prepare("SELECT COUNT(*) AS count FROM organization_members WHERE user_id = ?").bind(resourceId).first<{ count: number }>();
			if ((memberships?.count ?? 0) > 1) return scimError("Cannot change email for a user who belongs to multiple organizations", 409, "mutability");
		}
		if (externalId && externalId !== current.external_id) {
			const conflict = await env.DB.prepare("SELECT user_id FROM scim_identities WHERE organization_id = ? AND external_id = ? AND user_id != ?").bind(orgId, externalId, resourceId).first<{ user_id: string }>();
			if (conflict) return scimError("externalId already exists", 409, "uniqueness");
		}
		const now = nowSeconds();
		const statements = [];
		if (userName !== current.user_name) statements.push(env.DB.prepare("UPDATE users SET email = ? WHERE id = ?").bind(userName, resourceId));
		if (nameChanged) statements.push(env.DB.prepare("UPDATE users SET display_name = ? WHERE id = ?").bind(displayName, resourceId));
		statements.push(env.DB.prepare("UPDATE scim_identities SET user_name = ?, external_id = ?, updated_at = ? WHERE organization_id = ? AND user_id = ?").bind(userName, externalId, now, orgId, resourceId));
		if (active && !current.role) {
			statements.push(env.DB.prepare("INSERT OR IGNORE INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)").bind(orgId, resourceId, auth.role, now));
		}
		if (!active && current.role) {
			if (current.role === "owner") return scimError("The organization owner cannot be deactivated by SCIM", 409, "mutability");
			statements.push(env.DB.prepare("DELETE FROM organization_members WHERE organization_id = ? AND user_id = ?").bind(orgId, resourceId));
			statements.push(env.DB.prepare("DELETE FROM chat_conversations WHERE organization_id = ? AND user_id = ?").bind(orgId, resourceId));
		}
		await env.DB.batch(statements);
		const updated = await loadScimUser(env, orgId, resourceId);
		if (!updated) return scimError("User not found", 404);
		await recordAuditEvent(env, orgId, null, "scim.user_updated", { user_id: resourceId, active });
		return scimJson(scimUserResource(updated, baseUrl));
	}

	return scimError("Method not allowed", 405);
}
