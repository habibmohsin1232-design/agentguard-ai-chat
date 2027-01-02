import type { Env } from "./types";
import { asString, fail, isRecord, json, nowSeconds, readJsonBody, type JsonRecord } from "./http";
import { hashPassword, randomToken, sha256, validEmail } from "./security";
import { recordAuditEvent } from "./audit";
import { entitlementError } from "./contracts";

const SCIM_CONTENT_TYPE = "application/scim+json; charset=utf-8";
const USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
const ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error";
const LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group";

function readScimJsonBody(request: Request) {
	return readJsonBody(request, 64 * 1024, ["application/json", "application/scim+json"]);
}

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
	const bearer = header ? /^Bearer\s+([^\s]+)$/i.exec(header.trim()) : null;
	if (!bearer) return null;
	const token = bearer[1];
	if (!/^ags_[A-Za-z0-9_-]{1,20}_[A-Za-z0-9_-]{20,120}$/.test(token)) return null;
	const row = await env.DB.prepare(
		"SELECT id, organization_id, role FROM scim_tokens WHERE token_hash = ? AND organization_id = ? AND revoked_at IS NULL"
	).bind(await sha256(token), orgId).first<{ id: string; organization_id: string; role: "analyst" | "viewer" }>();
	if (!row) return null;
	await env.DB.prepare("UPDATE scim_tokens SET last_used_at = ? WHERE id = ? AND organization_id = ? AND revoked_at IS NULL").bind(nowSeconds(), row.id, orgId).run();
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
	base_role: string | null;
	email: string;
	display_name: string;
	role: string | null;
}

async function loadScimUser(env: Env, orgId: string, userId: string): Promise<ScimUserRow | null> {
	return env.DB.prepare(
		"SELECT s.organization_id, s.user_id, s.external_id, s.user_name, s.base_role, s.created_at, s.updated_at, u.email, u.display_name, m.role " +
		"FROM scim_identities s JOIN users u ON u.id = s.user_id LEFT JOIN organization_members m ON m.organization_id = s.organization_id AND m.user_id = s.user_id " +
		"WHERE s.organization_id = ? AND s.user_id = ?"
	).bind(orgId, userId).first<ScimUserRow>();
}

export const SCIM_MAPPED_ROLES = ["admin", "analyst", "viewer"] as const;
export type ScimMappedRole = typeof SCIM_MAPPED_ROLES[number];
const SCIM_ROLE_RANK: Record<ScimMappedRole, number> = { viewer: 1, analyst: 2, admin: 3 };

function isScimMappedRole(value: unknown): value is ScimMappedRole {
	return typeof value === "string" && (SCIM_MAPPED_ROLES as readonly string[]).includes(value);
}

function highestScimRole(roles: readonly ScimMappedRole[]): ScimMappedRole | null {
	let result: ScimMappedRole | null = null;
	for (const role of roles) {
		if (!result || SCIM_ROLE_RANK[role] > SCIM_ROLE_RANK[result]) result = role;
	}
	return result;
}

/**
 * Recomputes organization membership roles for SCIM-managed users from their
 * mapped SCIM groups. Owners are never changed. When a user has no mapped
 * group, the SCIM provisioning base role is applied instead.
 */
async function syncScimGroupRoles(
	env: Env,
	orgId: string,
	userIds: Iterable<string>,
	now: number,
	source: string,
	actorId: string | null = null
): Promise<Array<{ user_id: string; previous_role: string; role: ScimMappedRole }>> {
	const unique = [...new Set(userIds)].filter(id => typeof id === "string" && id.length > 0 && id.length <= 100).slice(0, 1000);
	const changes: Array<{ user_id: string; previous_role: string; role: ScimMappedRole }> = [];
	for (const userId of unique) {
		const membership = await env.DB.prepare(
			"SELECT role, manual_role_override, role_override, manual_override FROM organization_members WHERE organization_id = ? AND user_id = ?"
		).bind(orgId, userId).first<{ role: string; manual_role_override: number | null; role_override: number | null; manual_override: number | null }>();
		if (!membership || membership.role === "owner") continue;
		if (Boolean(membership.manual_role_override) || Boolean(membership.role_override) || Boolean(membership.manual_override)) continue;
		const mapped = await env.DB.prepare(
			"SELECT m.role FROM scim_group_members g JOIN scim_group_role_mappings m ON m.organization_id = g.organization_id AND m.group_id = g.group_id " +
			"WHERE g.organization_id = ? AND g.user_id = ?"
		).bind(orgId, userId).all<{ role: string }>();
		const mappedRoles = mapped.results.map(row => row.role).filter(isScimMappedRole);
		let effective = highestScimRole(mappedRoles);
		if (!effective) {
			const identity = await env.DB.prepare(
				"SELECT base_role FROM scim_identities WHERE organization_id = ? AND user_id = ?"
			).bind(orgId, userId).first<{ base_role: string | null }>();
			if (identity?.base_role === "analyst" || identity?.base_role === "viewer") effective = identity.base_role;
		}
		if (!effective || effective === membership.role) continue;
		const update = await env.DB.prepare(
			"UPDATE organization_members SET role = ? WHERE organization_id = ? AND user_id = ? AND role = ? AND role != 'owner' AND COALESCE(manual_role_override, 0) = 0 AND COALESCE(role_override, 0) = 0 AND COALESCE(manual_override, 0) = 0"
		).bind(effective, orgId, userId, membership.role).run();
		if ((update.meta.changes ?? 0) !== 1) continue;
		changes.push({ user_id: userId, previous_role: membership.role, role: effective });
		await recordAuditEvent(env, orgId, actorId, "scim.member_role_synced", {
			user_id: userId,
			previous_role: membership.role,
			role: effective,
			source
		}, { createdAt: now });
	}
	return changes;
}

async function scimGroupMemberIds(env: Env, orgId: string, groupId: string): Promise<string[]> {
	const rows = await env.DB.prepare(
		"SELECT user_id FROM scim_group_members WHERE organization_id = ? AND group_id = ?"
	).bind(orgId, groupId).all<{ user_id: string }>();
	return rows.results.map(row => row.user_id);
}

export async function listScimGroupsForOrg(env: Env, orgId: string): Promise<Response> {
	const groups = await env.DB.prepare(
		"SELECT g.group_id, g.external_id, g.display_name, g.created_at, g.updated_at, r.role AS mapped_role " +
		"FROM scim_groups g LEFT JOIN scim_group_role_mappings r ON r.organization_id = g.organization_id AND r.group_id = g.group_id " +
		"WHERE g.organization_id = ? ORDER BY g.display_name ASC, g.group_id ASC LIMIT 500"
	).bind(orgId).all<{ group_id: string; external_id: string | null; display_name: string; created_at: number; updated_at: number; mapped_role: string | null }>();
	const memberCounts = await env.DB.prepare(
		"SELECT group_id, COUNT(*) AS count FROM scim_group_members WHERE organization_id = ? GROUP BY group_id"
	).bind(orgId).all<{ group_id: string; count: number }>();
	const countByGroup = new Map(memberCounts.results.map(row => [row.group_id, Number(row.count)]));
	return json({
		groups: groups.results.map(group => ({
			group_id: group.group_id,
			external_id: group.external_id,
			display_name: group.display_name,
			member_count: countByGroup.get(group.group_id) ?? 0,
			role: group.mapped_role,
			created_at: group.created_at,
			updated_at: group.updated_at
		})),
		assignableRoles: SCIM_MAPPED_ROLES
	});
}

export async function setScimGroupRoleMapping(request: Request, env: Env, orgId: string, groupId: string, actorId: string): Promise<Response> {
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	if (!groupId || groupId.length > 100) return fail("SCIM group not found", 404);
	const role = input.role;
	if (!isScimMappedRole(role)) return fail("role must be admin, analyst, or viewer", 400);
	const actorRole = await env.DB.prepare("SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?").bind(orgId, actorId).first<{ role: string }>();
	if (role === "admin" && actorRole?.role !== "owner") return fail("Only the organization owner can map a SCIM group to admin", 403);
	const group = await env.DB.prepare(
		"SELECT group_id FROM scim_groups WHERE organization_id = ? AND group_id = ?"
	).bind(orgId, groupId).first<{ group_id: string }>();
	if (!group) return fail("SCIM group not found", 404);
	const now = nowSeconds();
	const existing = await env.DB.prepare(
		"SELECT role FROM scim_group_role_mappings WHERE organization_id = ? AND group_id = ?"
	).bind(orgId, groupId).first<{ role: string }>();
	if (existing) {
		await env.DB.prepare(
			"UPDATE scim_group_role_mappings SET role = ?, updated_at = ? WHERE organization_id = ? AND group_id = ?"
		).bind(role, now, orgId, groupId).run();
	} else {
		await env.DB.prepare(
			"INSERT INTO scim_group_role_mappings (organization_id, group_id, role, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)"
		).bind(orgId, groupId, role, actorId, now, now).run();
	}
	await recordAuditEvent(env, orgId, actorId, existing ? "scim.group_role_updated" : "scim.group_role_mapped", {
		group_id: groupId,
		role,
		...(existing ? { previous_role: existing.role } : {})
	});
	const memberIds = await scimGroupMemberIds(env, orgId, groupId);
	const changes = await syncScimGroupRoles(env, orgId, memberIds, now, existing ? "mapping_updated" : "mapping_created", actorId);
	return json({ group_id: groupId, role, created: !existing, updated: Boolean(existing), member_count: memberIds.length, role_changes: changes.length });
}

export async function removeScimGroupRoleMapping(request: Request, env: Env, orgId: string, groupId: string, actorId: string): Promise<Response> {
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	if (!groupId || groupId.length > 100) return fail("SCIM group role mapping not found", 404);
	if (input.confirm !== true) return fail("Confirmation is required", 400);
	const existing = await env.DB.prepare(
		"SELECT role FROM scim_group_role_mappings WHERE organization_id = ? AND group_id = ?"
	).bind(orgId, groupId).first<{ role: string }>();
	if (!existing) return fail("SCIM group role mapping not found", 404);
	await env.DB.prepare(
		"DELETE FROM scim_group_role_mappings WHERE organization_id = ? AND group_id = ?"
	).bind(orgId, groupId).run();
	await recordAuditEvent(env, orgId, actorId, "scim.group_role_unmapped", { group_id: groupId, previous_role: existing.role });
	const memberIds = await scimGroupMemberIds(env, orgId, groupId);
	const changes = await syncScimGroupRoles(env, orgId, memberIds, nowSeconds(), "mapping_deleted", actorId);
	return json({ ok: true, group_id: groupId, member_count: memberIds.length, role_changes: changes.length });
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

interface ScimGroupRow {
	organization_id: string;
	group_id: string;
	external_id: string | null;
	display_name: string;
	created_at: number;
	updated_at: number;
}

interface ScimGroupMember {
	user_id: string;
	user_name: string;
	display_name: string;
}

async function loadScimGroup(env: Env, orgId: string, groupId: string): Promise<{ group: ScimGroupRow; members: ScimGroupMember[] } | null> {
	const group = await env.DB.prepare(
		"SELECT organization_id, group_id, external_id, display_name, created_at, updated_at FROM scim_groups WHERE organization_id = ? AND group_id = ?"
	).bind(orgId, groupId).first<ScimGroupRow>();
	if (!group) return null;
	const members = await env.DB.prepare(
		"SELECT m.user_id, i.user_name, u.display_name FROM scim_group_members m " +
		"JOIN scim_identities i ON i.organization_id = m.organization_id AND i.user_id = m.user_id " +
		"JOIN users u ON u.id = m.user_id WHERE m.organization_id = ? AND m.group_id = ? ORDER BY i.user_name ASC, m.user_id ASC"
	).bind(orgId, groupId).all<ScimGroupMember>();
	return { group, members: members.results };
}

function scimGroupResource(group: ScimGroupRow, members: ScimGroupMember[], baseUrl: string) {
	return {
		schemas: [GROUP_SCHEMA],
		id: group.group_id,
		externalId: group.external_id ?? undefined,
		displayName: group.display_name,
		members: members.map(member => ({
			value: member.user_id,
			display: member.display_name,
			$ref: `${baseUrl}/Users/${encodeURIComponent(member.user_id)}`
		})),
		meta: {
			resourceType: "Group",
			created: new Date(group.created_at * 1000).toISOString(),
			lastModified: new Date(group.updated_at * 1000).toISOString(),
			location: `${baseUrl}/Groups/${encodeURIComponent(group.group_id)}`
		}
	};
}

async function resolveGroupMembers(env: Env, orgId: string, value: unknown): Promise<string[] | null> {
	if (!Array.isArray(value) || value.length > 500) return null;
	const requested: string[] = [];
	for (const item of value) {
		if (!isRecord(item) || typeof item.value !== "string" || !item.value.trim() || item.value.trim().length > 100) return null;
		requested.push(item.value.trim());
	}
	const unique = [...new Set(requested)];
	if (!unique.length) return [];
	const identities = await env.DB.prepare("SELECT user_id FROM scim_identities WHERE organization_id = ?").bind(orgId).all<{ user_id: string }>();
	const allowed = new Set(identities.results.map(row => row.user_id));
	if (unique.some(userId => !allowed.has(userId))) return null;
	return unique;
}

async function syncGroupMembers(env: Env, orgId: string, groupId: string, memberIds: string[], now: number, prefixStatements: ReturnType<D1Database["prepare"]>[] = []): Promise<void> {
	const statements = [...prefixStatements, env.DB.prepare("DELETE FROM scim_group_members WHERE organization_id = ? AND group_id = ?").bind(orgId, groupId)];
	for (const userId of memberIds) {
		statements.push(env.DB.prepare(
			"INSERT OR IGNORE INTO scim_group_members (organization_id, group_id, user_id, created_at) VALUES (?, ?, ?, ?)"
		).bind(orgId, groupId, userId, now));
	}
	await env.DB.batch(statements);
}

async function handleScimGroupRequest(request: Request, env: Env, orgId: string, resourceId: string, baseUrl: string, auth: ScimAuth): Promise<Response> {
	if (!resourceId && request.method === "GET") {
		const url = new URL(request.url);
		const startIndex = Math.min(Math.max(Number(url.searchParams.get("startIndex") ?? "1") || 1, 1), 1_000_000);
		const count = Math.min(Math.max(Number(url.searchParams.get("count") ?? "100") || 100, 0), 200);
		const filter = url.searchParams.get("filter");
		let where = "";
		const bindings: unknown[] = [orgId];
		if (filter) {
			const match = /^\s*(displayName|externalId)\s+eq\s+"([^"]+)"\s*$/i.exec(filter);
			if (!match) return scimError("Unsupported filter", 400, "invalidFilter");
			where = match[1].toLowerCase() === "displayname" ? " AND display_name = ?" : " AND external_id = ?";
			bindings.push(match[2]);
		}
		const all = await env.DB.prepare(
			"SELECT organization_id, group_id, external_id, display_name, created_at, updated_at FROM scim_groups WHERE organization_id = ?" + where + " ORDER BY display_name ASC, group_id ASC"
		).bind(...bindings).all<ScimGroupRow>();
		const page = all.results.slice(startIndex - 1, startIndex - 1 + count);
		const resources = [];
		for (const group of page) {
			const loaded = await loadScimGroup(env, orgId, group.group_id);
			if (loaded) resources.push(scimGroupResource(loaded.group, loaded.members, baseUrl));
		}
		return scimJson({ schemas: [LIST_SCHEMA], totalResults: all.results.length, startIndex, itemsPerPage: resources.length, Resources: resources });
	}

	if (!resourceId && request.method === "POST") {
		const input = await readScimJsonBody(request);
		if (input instanceof Response) return scimError("Invalid JSON body", 400);
		const displayName = asString(input.displayName, 100);
		if (!displayName) return scimError("displayName is required", 400, "invalidValue");
		const externalId = input.externalId === undefined || input.externalId === null || input.externalId === "" ? null : asString(input.externalId, 255);
		if (input.externalId !== undefined && input.externalId !== null && input.externalId !== "" && !externalId) return scimError("externalId is invalid", 400, "invalidValue");
		const members = input.members === undefined ? [] : await resolveGroupMembers(env, orgId, input.members);
		if (members === null) return scimError("members must reference SCIM users in this organization", 400, "invalidValue");
		const duplicateName = await env.DB.prepare("SELECT group_id FROM scim_groups WHERE organization_id = ? AND display_name = ?").bind(orgId, displayName).first<{ group_id: string }>();
		if (duplicateName) return scimError("A group with this displayName already exists", 409, "uniqueness");
		if (externalId) {
			const duplicateExternal = await env.DB.prepare("SELECT group_id FROM scim_groups WHERE organization_id = ? AND external_id = ?").bind(orgId, externalId).first<{ group_id: string }>();
			if (duplicateExternal) return scimError("externalId already exists in this organization", 409, "uniqueness");
		}
		const groupId = crypto.randomUUID();
		const now = nowSeconds();
		const statements = [env.DB.prepare(
			"INSERT INTO scim_groups (organization_id, group_id, external_id, display_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)"
		).bind(orgId, groupId, externalId, displayName, now, now)];
		for (const userId of members) {
			statements.push(env.DB.prepare("INSERT INTO scim_group_members (organization_id, group_id, user_id, created_at) VALUES (?, ?, ?, ?)").bind(orgId, groupId, userId, now));
		}
		try {
			await env.DB.batch(statements);
		} catch {
			return scimError("Group could not be created because of a conflict", 409, "uniqueness");
		}
		const loaded = await loadScimGroup(env, orgId, groupId);
		if (!loaded) return scimError("Unable to load group", 500);
		await recordAuditEvent(env, orgId, null, "scim.group_created", { group_id: groupId, member_count: members.length });
		if (members.length) await syncScimGroupRoles(env, orgId, members, now, "group_created");
		return scimJson(scimGroupResource(loaded.group, loaded.members, baseUrl), 201, { Location: `${baseUrl}/Groups/${encodeURIComponent(groupId)}` });
	}

	if (!resourceId) return scimError("Method not allowed", 405);
	const current = await loadScimGroup(env, orgId, resourceId);
	if (!current) return scimError("Group not found", 404);
	if (request.method === "GET") return scimJson(scimGroupResource(current.group, current.members, baseUrl));

	if (request.method === "DELETE") {
		const previousMemberIds = current.members.map(member => member.user_id);
		const result = await env.DB.prepare("DELETE FROM scim_groups WHERE organization_id = ? AND group_id = ?").bind(orgId, resourceId).run();
		if ((result.meta.changes ?? 0) !== 1) return scimError("Group not found", 404);
		await recordAuditEvent(env, orgId, null, "scim.group_deleted", { group_id: resourceId });
		if (previousMemberIds.length) await syncScimGroupRoles(env, orgId, previousMemberIds, nowSeconds(), "group_deleted");
		return new Response(null, { status: 204 });
	}

	if (request.method === "PUT" || request.method === "PATCH") {
		const input = await readScimJsonBody(request);
		if (input instanceof Response) return scimError("Invalid JSON body", 400);
		if (request.method === "PUT" && !Array.isArray(input.members)) return scimError("members array is required", 400, "invalidValue");
		let displayName = current.group.display_name;
		let externalId = current.group.external_id;
		let memberIds = current.members.map(member => member.user_id);
		const previousMemberIds = [...memberIds];
		let membersChanged = false;
		if (request.method === "PUT") {
			externalId = input.externalId === undefined || input.externalId === null || input.externalId === "" ? null : asString(input.externalId, 255);
			if (input.externalId !== undefined && input.externalId !== null && input.externalId !== "" && !externalId) return scimError("externalId is invalid", 400, "invalidValue");
			const nextMembers = await resolveGroupMembers(env, orgId, input.members);
			if (nextMembers === null) return scimError("members must reference SCIM users in this organization", 400, "invalidValue");
			memberIds = nextMembers;
			membersChanged = true;
		} else {
			if (!Array.isArray(input.Operations)) return scimError("Operations array is required", 400, "invalidSyntax");
			if (input.Operations.length > 100) return scimError("Too many patch operations", 400, "tooMany");
			for (const item of input.Operations) {
				if (!isRecord(item) || typeof item.op !== "string") return scimError("Invalid patch operation", 400, "invalidSyntax");
				const op = item.op.toLowerCase();
				if (!["add", "remove", "replace"].includes(op)) return scimError("Unsupported patch operation", 400, "invalidSyntax");
				const path = typeof item.path === "string" ? item.path.trim() : "";
				const lowerPath = path.toLowerCase();
				if (!path && isRecord(item.value)) {
					if (Object.prototype.hasOwnProperty.call(item.value, "displayName")) {
						const value = asString(item.value.displayName, 100);
						if (!value) return scimError("displayName is invalid", 400, "invalidValue");
						displayName = value;
					}
					if (Object.prototype.hasOwnProperty.call(item.value, "externalId")) {
						externalId = item.value.externalId === null || item.value.externalId === "" ? null : asString(item.value.externalId, 255);
						if (item.value.externalId !== null && item.value.externalId !== "" && !externalId) return scimError("externalId is invalid", 400, "invalidValue");
					}
					if (Object.prototype.hasOwnProperty.call(item.value, "members")) {
						const next = await resolveGroupMembers(env, orgId, item.value.members);
						if (next === null) return scimError("members must reference SCIM users in this organization", 400, "invalidValue");
						memberIds = next;
						membersChanged = true;
					}
					continue;
				}
				if (lowerPath === "displayname") {
					const value = asString(item.value, 100);
					if (!value) return scimError("displayName is invalid", 400, "invalidValue");
					displayName = value;
				} else if (lowerPath === "externalid") {
					externalId = item.value === null || item.value === "" ? null : asString(item.value, 255);
					if (item.value !== null && item.value !== "" && !externalId) return scimError("externalId is invalid", 400, "invalidValue");
				} else if (lowerPath === "members" || lowerPath.startsWith("members[")) {
					if (op === "remove") {
						const match = /^members\[value\s+eq\s+"([^"]+)"\]$/i.exec(path);
						if (match) {
							memberIds = memberIds.filter(id => id !== match[1]);
						} else if (item.value === undefined) {
							memberIds = [];
						} else {
							const removeIds = await resolveGroupMembers(env, orgId, Array.isArray(item.value) ? item.value : [item.value]);
							if (removeIds === null) return scimError("members must reference SCIM users in this organization", 400, "invalidValue");
							const removeSet = new Set(removeIds);
							memberIds = memberIds.filter(id => !removeSet.has(id));
						}
					} else {
						const next = await resolveGroupMembers(env, orgId, Array.isArray(item.value) ? item.value : [item.value]);
						if (next === null) return scimError("members must reference SCIM users in this organization", 400, "invalidValue");
						if (op === "add") memberIds = [...new Set([...memberIds, ...next])];
						else memberIds = next;
					}
					membersChanged = true;
				} else {
					return scimError("Unsupported patch path", 400, "invalidPath");
				}
			}
		}
		if (!displayName) return scimError("displayName is invalid", 400, "invalidValue");
		const duplicateName = await env.DB.prepare("SELECT group_id FROM scim_groups WHERE organization_id = ? AND display_name = ? AND group_id != ?").bind(orgId, displayName, resourceId).first<{ group_id: string }>();
		if (duplicateName) return scimError("A group with this displayName already exists", 409, "uniqueness");
		if (externalId) {
			const duplicateExternal = await env.DB.prepare("SELECT group_id FROM scim_groups WHERE organization_id = ? AND external_id = ? AND group_id != ?").bind(orgId, externalId, resourceId).first<{ group_id: string }>();
			if (duplicateExternal) return scimError("externalId already exists in this organization", 409, "uniqueness");
		}
		const now = nowSeconds();
		try {
			const update = env.DB.prepare("UPDATE scim_groups SET display_name = ?, external_id = ?, updated_at = ? WHERE organization_id = ? AND group_id = ?").bind(displayName, externalId, now, orgId, resourceId);
			if (membersChanged) await syncGroupMembers(env, orgId, resourceId, memberIds, now, [update]);
			else await update.run();
		} catch {
			return scimError("Group could not be updated because of a conflict", 409, "uniqueness");
		}
		const updated = await loadScimGroup(env, orgId, resourceId);
		if (!updated) return scimError("Group not found", 404);
		await recordAuditEvent(env, orgId, null, "scim.group_updated", { group_id: resourceId, member_count: updated.members.length });
		if (membersChanged) await syncScimGroupRoles(env, orgId, [...previousMemberIds, ...memberIds], now, "group_updated");
		return scimJson(scimGroupResource(updated.group, updated.members, baseUrl));
	}
	return scimError("Method not allowed", 405);
}

async function handleScimBulkRequest(request: Request, env: Env, orgId: string, baseUrl: string): Promise<Response> {
	const input = await readScimJsonBody(request);
	if (input instanceof Response) return scimError("Invalid JSON body", 400);
	if (!Array.isArray(input.Operations) || input.Operations.length === 0) {
		return scimError("Operations array is required", 400, "invalidSyntax");
	}
	if (input.Operations.length > 100) return scimError("Too many bulk operations", 400, "tooMany");
	const failOnErrors = typeof input.failOnErrors === "number" && Number.isInteger(input.failOnErrors) && input.failOnErrors >= 0
		? input.failOnErrors
		: 0;
	const origin = new URL(request.url).origin;
	const idMap = new Map<string, string>();
	const results: Array<Record<string, unknown>> = [];
	let errors = 0;
	outer: for (const operation of input.Operations) {
		if (!isRecord(operation)) {
			results.push({ method: "POST", status: "400", scimType: "invalidSyntax", detail: "Invalid bulk operation" });
			errors++;
			if (failOnErrors && errors >= failOnErrors) break outer;
			continue;
		}
		const method = typeof operation.method === "string" ? operation.method.toUpperCase() : "";
		if (!["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
			results.push({ method: operation.method, status: "400", scimType: "invalidSyntax", detail: "Unsupported method" });
			errors++;
			if (failOnErrors && errors >= failOnErrors) break outer;
			continue;
		}
		let path = typeof operation.path === "string" ? operation.path.trim() : "";
		path = path.replace(/\{\{bulkId:([^}]+)\}\}/g, (_, bulkId) => idMap.get(String(bulkId).trim()) ?? "");
		if (!path.startsWith("/")) path = `/${path}`;
		if (!/^\/(Users|Groups)(\/[^/]+)?$/.test(path)) {
			results.push({ method: operation.method, bulkId: operation.bulkId, status: "400", scimType: "invalidPath", detail: "Unsupported bulk path" });
			errors++;
			if (failOnErrors && errors >= failOnErrors) break outer;
			continue;
		}
		const opBody = operation.data === undefined ? (operation.value ?? {}) : operation.data;
		const opRequest = new Request(`${origin}/scim/v2/${encodeURIComponent(orgId)}${path}`, {
			method,
			headers: {
				Authorization: request.headers.get("authorization") ?? "",
				"Content-Type": "application/json"
			},
			body: method === "DELETE" ? undefined : JSON.stringify(isRecord(opBody) ? opBody : {})
		});
		const response = await handleScimRequest(opRequest, env, `/scim/v2/${orgId}${path}`);
		const text = await response.text();
		let parsed: unknown = null;
		try { parsed = text ? JSON.parse(text) : null; } catch { parsed = text; }
		const entry: Record<string, unknown> = {
			method: operation.method,
			status: String(response.status)
		};
		if (operation.bulkId !== undefined) entry.bulkId = operation.bulkId;
		const location = response.headers.get("location");
		if (location) entry.location = location;
		if (parsed !== null) entry.response = parsed;
		results.push(entry);
		if (typeof operation.bulkId === "string" && isRecord(parsed) && typeof parsed.id === "string") {
			idMap.set(operation.bulkId, parsed.id);
		}
		if (response.status >= 400) {
			errors++;
			if (failOnErrors && errors >= failOnErrors) break outer;
		}
	}
	return scimJson({ schemas: [BULK_RESPONSE_SCHEMA], Operations: results });
}

const BULK_REQUEST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:BulkRequest";
const BULK_RESPONSE_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:BulkResponse";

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
			bulk: { supported: true, maxOperations: 100, maxPayloadSize: 1048576 },
			filter: { supported: true, maxResults: 200 },
			changePassword: { supported: false },
			sort: { supported: false },
			etag: { supported: false },
			authenticationSchemes: [{ type: "oauthbearertoken", name: "OAuth Bearer Token", description: "Organization-scoped SCIM bearer token" }]
		});
	}

	if (resource === "Bulk" && request.method === "POST" && !resourceId) return handleScimBulkRequest(request, env, orgId, baseUrl);
	if (resource === "Groups") return handleScimGroupRequest(request, env, orgId, resourceId, baseUrl, auth);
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
		const input = await readScimJsonBody(request);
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
			const blocked = await entitlementError(env, orgId, "seats");
			if (blocked) return scimError("Enterprise plan seat limit reached or contract is not active", 403, "mutability");
			try {
				await env.DB.batch([
					env.DB.prepare("UPDATE users SET disabled_at = NULL WHERE id = ?").bind(userId),
					env.DB.prepare("INSERT INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)").bind(orgId, userId, auth.role, now),
					env.DB.prepare("INSERT INTO scim_identities (organization_id, user_id, external_id, user_name, base_role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)").bind(orgId, userId, externalId, rawEmail, auth.role, now, now)
				]);
			} catch {
				return scimError("Enterprise plan seat limit reached or contract is not active", 403, "mutability");
			}
		} else {
			userId = crypto.randomUUID();
			const passwordHash = await hashPassword(randomToken(48));
			const displayName = displayNameFrom(input, rawEmail);
			const blocked = await entitlementError(env, orgId, "seats");
			if (blocked) return scimError("Enterprise plan seat limit reached or contract is not active", 403, "mutability");
			try {
				await env.DB.batch([
					env.DB.prepare("INSERT INTO users (id, email, display_name, password_hash, created_at) VALUES (?, ?, ?, ?, ?)").bind(userId, rawEmail, displayName, passwordHash, now),
					env.DB.prepare("INSERT INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)").bind(orgId, userId, auth.role, now),
					env.DB.prepare("INSERT INTO scim_identities (organization_id, user_id, external_id, user_name, base_role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)").bind(orgId, userId, externalId, rawEmail, auth.role, now, now)
				]);
			} catch {
				return scimError("Enterprise plan seat limit reached or contract is not active", 403, "mutability");
			}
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
			env.DB.prepare("DELETE FROM scim_group_members WHERE organization_id = ? AND user_id = ?").bind(orgId, resourceId),
			env.DB.prepare("UPDATE sso_identities SET disabled_at = ? WHERE organization_id = ? AND user_id = ?").bind(now, orgId, resourceId),
			env.DB.prepare("DELETE FROM scim_identities WHERE organization_id = ? AND user_id = ?").bind(orgId, resourceId)
		]);
		if ((remaining?.count ?? 0) === 0) {
			await env.DB.prepare("UPDATE users SET disabled_at = ? WHERE id = ?").bind(now, resourceId).run();
		}
		await recordAuditEvent(env, orgId, null, "scim.user_deleted", { user_id: resourceId });
		return new Response(null, { status: 204 });
	}

	if (request.method === "PATCH" || request.method === "PUT") {
		const input = await readScimJsonBody(request);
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
			const blocked = await entitlementError(env, orgId, "seats");
			if (blocked) return scimError("Enterprise plan seat limit reached or contract is not active", 403, "mutability");
			const baseRole = current.base_role === "analyst" ? "analyst" : "viewer";
			statements.push(env.DB.prepare("INSERT OR IGNORE INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)").bind(orgId, resourceId, baseRole, now));
			statements.push(env.DB.prepare("UPDATE sso_identities SET disabled_at = NULL WHERE organization_id = ? AND user_id = ?").bind(orgId, resourceId));
		}
		if (!active) {
			if (current.role === "owner") return scimError("The organization owner cannot be deactivated by SCIM", 409, "mutability");
			if (current.role) {
				statements.push(env.DB.prepare("DELETE FROM organization_members WHERE organization_id = ? AND user_id = ?").bind(orgId, resourceId));
				statements.push(env.DB.prepare("DELETE FROM chat_conversations WHERE organization_id = ? AND user_id = ?").bind(orgId, resourceId));
			}
			statements.push(env.DB.prepare("DELETE FROM scim_group_members WHERE organization_id = ? AND user_id = ?").bind(orgId, resourceId));
			statements.push(env.DB.prepare("UPDATE sso_identities SET disabled_at = ? WHERE organization_id = ? AND user_id = ?").bind(now, orgId, resourceId));
		}
		try {
			await env.DB.batch(statements);
		} catch {
			return scimError("Enterprise plan seat limit reached or contract is not active", 403, "mutability");
		}
		if (active) await syncScimGroupRoles(env, orgId, [resourceId], now, "user_updated");
		const updated = await loadScimUser(env, orgId, resourceId);
		if (!updated) return scimError("User not found", 404);
		await recordAuditEvent(env, orgId, null, "scim.user_updated", { user_id: resourceId, active });
		return scimJson(scimUserResource(updated, baseUrl));
	}

	return scimError("Method not allowed", 405);
}
