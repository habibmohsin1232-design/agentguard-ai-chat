import type { Env, SessionContext } from "./types";
import { asString, fail, json, nowSeconds, readJsonBody, type JsonRecord } from "./http";
import { recordAuditEvent } from "./audit";
import { redactSecrets } from "./siem";
import type { DetectionCategory, InspectionDirection } from "./ai-detection";

/**
 * Enterprise AI security policies. Policies are organization scoped and drive
 * deterministic inspection decisions. Enforcement mode is advisory by default:
 * a "block" policy still only records a decision until the caller supplies the
 * gateway authorization and a recorded human approval (handled in ai-runtime).
 */

export const AI_POLICY_TYPES = ["prompt_injection", "jailbreak", "sensitive_data", "tool_call", "mcp_access", "intent", "access", "rate", "custom"] as const;
export const AI_ENFORCEMENT_MODES = ["monitor", "warn", "redact", "block"] as const;
export const AI_POLICY_SEVERITIES = ["high", "medium", "low"] as const;

export type AiPolicyType = (typeof AI_POLICY_TYPES)[number];
export type AiEnforcementMode = (typeof AI_ENFORCEMENT_MODES)[number];

export interface AiPolicyRow {
	id: string;
	organization_id: string;
	name: string;
	description: string;
	policy_type: string;
	enabled: number;
	enforcement_mode: string;
	severity: string;
	rules_json: string;
	created_by: string | null;
	created_at: number;
	updated_at: number;
}

const POLICY_COLUMNS = "id, organization_id, name, description, policy_type, enabled, enforcement_mode, severity, rules_json, created_by, created_at, updated_at";

function redactPolicyText(value: string): string {
	const redacted = redactSecrets(value);
	return typeof redacted === "string" ? redacted : "[REDACTED]";
}

export function publicAiPolicy(row: AiPolicyRow) {
	return {
		id: row.id,
		name: row.name,
		description: row.description,
		policyType: row.policy_type,
		enabled: row.enabled === 1,
		enforcementMode: row.enforcement_mode,
		severity: row.severity,
		rules: safeRules(row.rules_json),
		createdBy: row.created_by,
		createdAt: row.created_at,
		updatedAt: row.updated_at
	};
}

function safeRules(value: string): JsonRecord {
	try {
		const parsed: unknown = JSON.parse(value);
		return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed) ? (parsed as JsonRecord) : {};
	} catch {
		return {};
	}
}

export async function listAiPolicies(env: Env, orgId: string): Promise<Response> {
	const rows = await env.DB.prepare(
		`SELECT ${POLICY_COLUMNS} FROM ai_policies WHERE organization_id = ? ORDER BY enabled DESC, policy_type, name`
	).bind(orgId).all<AiPolicyRow>();
	return json({ policies: rows.results.map(publicAiPolicy), policyTypes: AI_POLICY_TYPES, enforcementModes: AI_ENFORCEMENT_MODES });
}

export async function getAiPolicy(env: Env, orgId: string, policyId: string): Promise<Response> {
	const row = await env.DB.prepare(
		`SELECT ${POLICY_COLUMNS} FROM ai_policies WHERE id = ? AND organization_id = ?`
	).bind(policyId, orgId).first<AiPolicyRow>();
	return row ? json({ policy: publicAiPolicy(row) }) : fail("Policy not found", 404);
}

export async function createAiPolicy(request: Request, env: Env, orgId: string, session: SessionContext): Promise<Response> {
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	const nameInput = asString(input.name, 120);
	const name = nameInput ? redactPolicyText(nameInput) : null;
	if (!name) return fail("name of 1 to 120 characters is required", 400);
	const policyType = asString(input.policyType, 40);
	if (!policyType || !(AI_POLICY_TYPES as readonly string[]).includes(policyType)) return fail("policyType is invalid", 400);
	const enforcementMode = input.enforcementMode === undefined ? "monitor" : asString(input.enforcementMode, 20);
	if (!enforcementMode || !(AI_ENFORCEMENT_MODES as readonly string[]).includes(enforcementMode)) return fail("enforcementMode is invalid", 400);
	const severity = input.severity === undefined ? "medium" : asString(input.severity, 10);
	if (!severity || !(AI_POLICY_SEVERITIES as readonly string[]).includes(severity)) return fail("severity is invalid", 400);
	const descriptionInput = input.description === undefined ? "" : asString(input.description, 500);
	const description = descriptionInput === null ? null : redactPolicyText(descriptionInput);
	if (description === null) return fail("description must be 1 to 500 characters", 400);
	const enabled = input.enabled === undefined ? true : input.enabled;
	if (typeof enabled !== "boolean") return fail("enabled must be a boolean", 400);
	let rulesJson = "{}";
	if (input.rules !== undefined) {
		if (typeof input.rules !== "object" || input.rules === null || Array.isArray(input.rules)) return fail("rules must be a JSON object", 400);
		rulesJson = JSON.stringify(redactSecrets(input.rules));
		if (new TextEncoder().encode(rulesJson).byteLength > 8192) return fail("rules is too large", 413);
	}
	const now = nowSeconds();
	const id = crypto.randomUUID();
	const existing = await env.DB.prepare("SELECT id FROM ai_policies WHERE organization_id = ? AND name = ?").bind(orgId, name).first<{ id: string }>();
	if (existing) return fail("A policy with this name already exists", 409);
	await env.DB.prepare(
		"INSERT INTO ai_policies (id, organization_id, name, description, policy_type, enabled, enforcement_mode, severity, rules_json, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
	).bind(id, orgId, name, description, policyType, enabled ? 1 : 0, enforcementMode, severity, rulesJson, session.user.id, now, now).run();
	await recordAuditEvent(env, orgId, session.user.id, "ai.policy_created", { policy_id: id, policy_type: policyType, enforcement_mode: enforcementMode });
	const row = await env.DB.prepare(`SELECT ${POLICY_COLUMNS} FROM ai_policies WHERE id = ? AND organization_id = ?`).bind(id, orgId).first<AiPolicyRow>();
	return row ? json({ policy: publicAiPolicy(row) }, 201) : fail("Policy not found", 404);
}

export async function updateAiPolicy(request: Request, env: Env, orgId: string, policyId: string, session: SessionContext): Promise<Response> {
	const existing = await env.DB.prepare(`SELECT ${POLICY_COLUMNS} FROM ai_policies WHERE id = ? AND organization_id = ?`).bind(policyId, orgId).first<AiPolicyRow>();
	if (!existing) return fail("Policy not found", 404);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	let name = existing.name;
	if (input.name !== undefined) {
		const nextInput = asString(input.name, 120);
		if (!nextInput) return fail("name must be 1 to 120 characters", 400);
		name = redactPolicyText(nextInput);
	}
	let description = existing.description;
	if (input.description !== undefined) {
		const nextInput = asString(input.description, 500);
		if (nextInput === null) return fail("description must be 1 to 500 characters", 400);
		description = redactPolicyText(nextInput);
	}
	let enforcementMode = existing.enforcement_mode;
	if (input.enforcementMode !== undefined) {
		const next = asString(input.enforcementMode, 20);
		if (!next || !(AI_ENFORCEMENT_MODES as readonly string[]).includes(next)) return fail("enforcementMode is invalid", 400);
		enforcementMode = next;
	}
	let severity = existing.severity;
	if (input.severity !== undefined) {
		const next = asString(input.severity, 10);
		if (!next || !(AI_POLICY_SEVERITIES as readonly string[]).includes(next)) return fail("severity is invalid", 400);
		severity = next;
	}
	let enabled = existing.enabled;
	if (input.enabled !== undefined) {
		if (typeof input.enabled !== "boolean") return fail("enabled must be a boolean", 400);
		enabled = input.enabled ? 1 : 0;
	}
	let rulesJson = existing.rules_json;
	if (input.rules !== undefined) {
		if (typeof input.rules !== "object" || input.rules === null || Array.isArray(input.rules)) return fail("rules must be a JSON object", 400);
		rulesJson = JSON.stringify(redactSecrets(input.rules));
		if (new TextEncoder().encode(rulesJson).byteLength > 8192) return fail("rules is too large", 413);
	}
	if (name !== existing.name) {
		const clash = await env.DB.prepare("SELECT id FROM ai_policies WHERE organization_id = ? AND name = ? AND id != ?").bind(orgId, name, policyId).first<{ id: string }>();
		if (clash) return fail("A policy with this name already exists", 409);
	}
	const now = nowSeconds();
	await env.DB.prepare(
		"UPDATE ai_policies SET name = ?, description = ?, enforcement_mode = ?, severity = ?, enabled = ?, rules_json = ?, updated_at = ? WHERE id = ? AND organization_id = ?"
	).bind(name, description, enforcementMode, severity, enabled, rulesJson, now, policyId, orgId).run();
	await recordAuditEvent(env, orgId, session.user.id, "ai.policy_updated", { policy_id: policyId, enforcement_mode: enforcementMode, enabled: enabled === 1 });
	const row = await env.DB.prepare(`SELECT ${POLICY_COLUMNS} FROM ai_policies WHERE id = ? AND organization_id = ?`).bind(policyId, orgId).first<AiPolicyRow>();
	return row ? json({ policy: publicAiPolicy(row) }) : fail("Policy not found", 404);
}

export async function deleteAiPolicy(env: Env, orgId: string, policyId: string, session: SessionContext): Promise<Response> {
	const existing = await env.DB.prepare("SELECT id FROM ai_policies WHERE id = ? AND organization_id = ?").bind(policyId, orgId).first<{ id: string }>();
	if (!existing) return fail("Policy not found", 404);
	await env.DB.prepare("DELETE FROM ai_policies WHERE id = ? AND organization_id = ?").bind(policyId, orgId).run();
	await recordAuditEvent(env, orgId, session.user.id, "ai.policy_deleted", { policy_id: policyId });
	return json({ deleted: true, policyId });
}

export async function loadEnabledPolicies(env: Env, orgId: string): Promise<AiPolicyRow[]> {
	const rows = await env.DB.prepare(
		`SELECT ${POLICY_COLUMNS} FROM ai_policies WHERE organization_id = ? AND enabled = 1`
	).bind(orgId).all<AiPolicyRow>();
	return rows.results;
}

export interface AiPolicyEvaluationContext {
	categories: readonly DetectionCategory[];
	direction: InspectionDirection;
	shadow?: boolean;
	mcpApproved?: boolean;
	intentAlignment?: "aligned" | "drift" | "scope_expansion" | "unknown";
}

export interface AiPolicyEvaluation {
	/** Strongest enforcement requested by the matched policies. */
	requested: "monitor" | "warn" | "redact" | "block";
	matchedPolicyIds: string[];
	matched: AiPolicyRow[];
}

const MODE_RANK: Record<string, number> = { monitor: 0, warn: 1, redact: 2, block: 3 };

function policyMatches(policy: AiPolicyRow, context: AiPolicyEvaluationContext): boolean {
	const type = policy.policy_type;
	if (type === "prompt_injection") return context.categories.includes("prompt_injection");
	if (type === "jailbreak") return context.categories.includes("jailbreak");
	if (type === "sensitive_data") return context.categories.includes("sensitive_data") || context.categories.includes("credential");
	if (type === "tool_call") return context.direction === "tool_call" || context.direction === "tool_result";
	if (type === "mcp_access") return context.direction === "mcp_call" || context.mcpApproved === false;
	if (type === "intent") return context.intentAlignment === "drift" || context.intentAlignment === "scope_expansion";
	if (type === "access") return context.shadow === true;
	// "rate" and "custom" policies are recorded but never auto-triggered from a
	// single content inspection; they require external rule evaluation.
	return false;
}

/**
 * Evaluates enabled policies against an inspection context and returns the
 * strongest requested enforcement among the matches. Authorization to actually
 * enforce is applied in ai-runtime, never here.
 */
export function evaluateAiPolicies(policies: readonly AiPolicyRow[], context: AiPolicyEvaluationContext): AiPolicyEvaluation {
	const matched: AiPolicyRow[] = [];
	let requested: "monitor" | "warn" | "redact" | "block" = "monitor";
	for (const policy of policies) {
		if (!policyMatches(policy, context)) continue;
		matched.push(policy);
		const mode = (policy.enforcement_mode in MODE_RANK ? policy.enforcement_mode : "monitor") as keyof typeof MODE_RANK;
		if (MODE_RANK[mode] > MODE_RANK[requested]) requested = mode as "monitor" | "warn" | "redact" | "block";
	}
	return { requested, matchedPolicyIds: matched.map(policy => policy.id), matched };
}
