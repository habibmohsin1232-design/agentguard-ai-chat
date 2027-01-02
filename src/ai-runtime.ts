import type { Env, SessionContext } from "./types";
import { asString, fail, json, nowSeconds, readJsonBody } from "./http";
import { recordAuditEvent } from "./audit";
import { entitlementError, loadContract, recordUsage } from "./contracts";
import { inspectContent, type DetectionCategory, type InspectionDirection } from "./ai-detection";
import { evaluateAiPolicies, loadEnabledPolicies } from "./ai-policies";
import { ensureAiAssetForMonitoringAsset, type AiAssetRow } from "./ai-inventory";
import { anomalySeverityForCount, upsertAiIncident, type AiIncidentCategory } from "./ai-incidents";
import { parseLimit, parseStringArray, severityRank } from "./ai-shared";
import { authenticateMonitoringIngest } from "./monitoring";
import { redactSecrets } from "./siem";

function redactRuntimeText(value: string): string {
	const redacted = redactSecrets(value);
	return typeof redacted === "string" ? redacted : "[REDACTED]";
}

/**
 * AI security runtime boundary. AgentGuard inspects reported prompts, responses,
 * tool calls, tool results, MCP calls, and file uploads, then returns an
 * advisory decision. Enforcement (blocking or redaction) is DISABLED unless the
 * customer has explicitly authorized it in the gateway configuration AND a
 * human has approved the specific enforcement target. AgentGuard never executes
 * a customer tool or changes a customer system.
 */

export const AI_INSPECTION_DIRECTIONS: readonly InspectionDirection[] = ["prompt", "response", "tool_call", "tool_result", "mcp_call", "file_upload"];
export const AI_CONTENT_TYPES = ["text", "json", "markdown", "code", "other"] as const;
export const AI_GATEWAY_MODES = ["monitor", "enforce"] as const;
export const AI_APPROVAL_ACTIONS = ["block", "redact", "restrict", "quarantine", "revoke_mcp", "disable_asset"] as const;
export const AI_APPROVAL_TARGET_TYPES = ["asset", "trace", "inspection", "incident", "mcp_server", "policy"] as const;
export const AI_POLICY_DECISIONS = ["allowed", "recorded", "warned", "would_redact", "would_block", "blocked", "redacted"] as const;

export interface AiInspectionRow {
	id: string;
	organization_id: string;
	asset_id: string | null;
	trace_ref: string | null;
	idempotency_key: string;
	direction: string;
	content_type: string;
	byte_size: number;
	redacted_excerpt: string;
	detected_categories_json: string;
	severity: string;
	risk_score: number;
	policy_decision: string;
	matched_policy_ids_json: string;
	enforcement_applied: number;
	source: string;
	created_at: number;
}

export interface AiGatewayConfigRow {
	organization_id: string;
	mode: string;
	mcp_deny_by_default: number;
	require_mcp_auth: number;
	allow_blocking: number;
	authorized_by: string | null;
	authorized_at: number | null;
	created_at: number;
	updated_at: number;
}

export interface AiEnforcementApprovalRow {
	id: string;
	organization_id: string;
	action: string;
	target_type: string;
	target_id: string;
	reason: string;
	status: string;
	requested_by: string | null;
	requested_at: number;
	decided_by: string | null;
	decided_at: number | null;
	decision_note: string;
	expires_at: number | null;
	created_at: number;
	updated_at: number;
}

const INSPECTION_COLUMNS = "id, organization_id, asset_id, trace_ref, idempotency_key, direction, content_type, byte_size, redacted_excerpt, detected_categories_json, severity, risk_score, policy_decision, matched_policy_ids_json, enforcement_applied, source, created_at";
const GATEWAY_COLUMNS = "organization_id, mode, mcp_deny_by_default, require_mcp_auth, allow_blocking, authorized_by, authorized_at, created_at, updated_at";
const APPROVAL_COLUMNS = "id, organization_id, action, target_type, target_id, reason, status, requested_by, requested_at, decided_by, decided_at, decision_note, expires_at, created_at, updated_at";

export function publicAiInspection(row: AiInspectionRow) {
	return {
		id: row.id,
		assetId: row.asset_id,
		traceRef: row.trace_ref,
		direction: row.direction,
		contentType: row.content_type,
		byteSize: row.byte_size,
		detectedCategories: parseStringArray(row.detected_categories_json),
		severity: row.severity,
		riskScore: row.risk_score,
		policyDecision: row.policy_decision,
		matchedPolicyIds: parseStringArray(row.matched_policy_ids_json, 100, 64),
		enforcementApplied: row.enforcement_applied === 1,
		source: row.source,
		redactedExcerpt: row.redacted_excerpt,
		createdAt: row.created_at
	};
}

export function publicAiGatewayConfig(row: AiGatewayConfigRow) {
	return {
		mode: row.mode,
		mcpDenyByDefault: row.mcp_deny_by_default === 1,
		requireMcpAuth: row.require_mcp_auth === 1,
		allowBlocking: row.allow_blocking === 1,
		authorizedBy: row.authorized_by,
		authorizedAt: row.authorized_at,
		updatedAt: row.updated_at
	};
}

export function publicAiApproval(row: AiEnforcementApprovalRow) {
	return {
		id: row.id,
		action: row.action,
		targetType: row.target_type,
		targetId: row.target_id,
		reason: row.reason,
		status: row.status,
		requestedBy: row.requested_by,
		requestedAt: row.requested_at,
		decidedBy: row.decided_by,
		decidedAt: row.decided_at,
		decisionNote: row.decision_note,
		expiresAt: row.expires_at
	};
}

const DEFAULT_GATEWAY: Omit<AiGatewayConfigRow, "organization_id" | "created_at" | "updated_at"> = {
	mode: "monitor",
	mcp_deny_by_default: 1,
	require_mcp_auth: 1,
	allow_blocking: 0,
	authorized_by: null,
	authorized_at: null
};

export async function loadGatewayConfig(env: Env, orgId: string): Promise<AiGatewayConfigRow> {
	const row = await env.DB.prepare(`SELECT ${GATEWAY_COLUMNS} FROM ai_gateway_config WHERE organization_id = ?`).bind(orgId).first<AiGatewayConfigRow>();
	if (row) return row;
	return { organization_id: orgId, ...DEFAULT_GATEWAY, created_at: 0, updated_at: 0 };
}

// ---------------------------------------------------------------------------
// Policy decision resolution
// ---------------------------------------------------------------------------

type PolicyDecision = (typeof AI_POLICY_DECISIONS)[number];

interface EnforcementContext {
	gateway: AiGatewayConfigRow;
	approvedTargets: Set<string>;
	approvedPolicies: Set<string>;
}

async function loadApprovedTargets(env: Env, orgId: string, now: number): Promise<{ targets: Set<string>; policies: Set<string> }> {
	const rows = await env.DB.prepare(
		"SELECT action, target_type, target_id, expires_at FROM ai_enforcement_approvals WHERE organization_id = ? AND status = 'approved'"
	).bind(orgId).all<{ action: string; target_type: string; target_id: string; expires_at: number | null }>();
	const targets = new Set<string>();
	const policies = new Set<string>();
	for (const row of rows.results) {
		if (row.expires_at !== null && row.expires_at <= now) continue;
		if (row.target_type === "asset") targets.add(row.target_id);
		if (row.target_type === "policy") policies.add(row.target_id);
	}
	return { targets, policies };
}

function resolveDecision(
	requested: "monitor" | "warn" | "redact" | "block",
	hasSignals: boolean,
	context: EnforcementContext,
	assetId: string,
	matchedPolicyIds: readonly string[]
): { decision: PolicyDecision; enforcementApplied: boolean } {
	const blockingAuthorized = context.gateway.mode === "enforce" && context.gateway.allow_blocking === 1;
	if (!hasSignals && requested === "monitor") return { decision: "allowed", enforcementApplied: false };
	if (requested === "monitor") return { decision: "recorded", enforcementApplied: false };
	if (requested === "warn") return { decision: "warned", enforcementApplied: false };
	if (requested === "redact") {
		const approved = blockingAuthorized && context.approvedTargets.has(assetId);
		return { decision: approved ? "redacted" : "would_redact", enforcementApplied: approved };
	}
	const approved = blockingAuthorized && (context.approvedTargets.has(assetId) || matchedPolicyIds.some(id => context.approvedPolicies.has(id)));
	return { decision: approved ? "blocked" : "would_block", enforcementApplied: approved };
}

function incidentCategoryFor(categories: readonly DetectionCategory[], asset: AiAssetRow): AiIncidentCategory {
	if (categories.includes("prompt_injection")) return "prompt_injection";
	if (categories.includes("jailbreak")) return "jailbreak";
	if (categories.includes("sensitive_data") || categories.includes("credential")) return "data_exposure";
	if (asset.is_shadow === 1) return "shadow_ai";
	return "policy_violation";
}

// ---------------------------------------------------------------------------
// Runtime inspection ingest
// ---------------------------------------------------------------------------

export async function ingestAiInspection(request: Request, env: Env): Promise<Response> {
	const asset = await authenticateMonitoringIngest(request, env);
	if (!asset) return fail("Invalid AI ingest credential", 401);
	const input = await readJsonBody(request, 96 * 1024);
	if (input instanceof Response) return input;

	const headerKey = request.headers.get("idempotency-key");
	const rawKey = headerKey ?? input.idempotencyKey;
	const idempotencyKeyInput = typeof rawKey === "string" ? rawKey.trim() : "";
	const idempotencyKey = redactRuntimeText(idempotencyKeyInput);
	if (!/^[A-Za-z0-9_.:-]{8,128}$/.test(idempotencyKey)) {
		return fail("A valid Idempotency-Key header or idempotencyKey field is required", 400);
	}
	const duplicate = await env.DB.prepare(
		`SELECT ${INSPECTION_COLUMNS} FROM ai_inspections WHERE organization_id = ? AND idempotency_key = ?`
	).bind(asset.organization_id, idempotencyKey).first<AiInspectionRow>();
	if (duplicate) {
		return json({ deduplicated: true, inspection: publicAiInspection(duplicate), decision: duplicate.policy_decision, enforcementApplied: duplicate.enforcement_applied === 1 });
	}

	const direction = asString(input.direction, 20);
	if (!direction || !(AI_INSPECTION_DIRECTIONS as readonly string[]).includes(direction)) {
		return fail("direction must be one of prompt, response, tool_call, tool_result, mcp_call, file_upload", 400);
	}
	if (typeof input.content !== "string" || input.content.length === 0) return fail("content is required", 400);
	const contentType = input.contentType === undefined ? "text" : asString(input.contentType, 20);
	if (!contentType || !(AI_CONTENT_TYPES as readonly string[]).includes(contentType)) return fail("contentType is invalid", 400);
	const sourceInput = input.source === undefined ? "gateway" : asString(input.source, 100);
	const source = sourceInput === null ? null : redactRuntimeText(sourceInput);
	if (!source) return fail("source must be 1 to 100 characters", 400);
	const traceRefInput = input.traceRef === undefined ? null : asString(input.traceRef, 200);
	const traceRef = traceRefInput === null ? null : redactRuntimeText(traceRefInput);

	const now = nowSeconds();
	const inspection = inspectContent(input.content, direction as InspectionDirection);
	const aiAsset = await ensureAiAssetForMonitoringAsset(env, { id: asset.id, organization_id: asset.organization_id, name: asset.name, asset_type: asset.asset_type, environment: asset.environment }, now);

	let contract = await loadContract(env, asset.organization_id);
	if (contract) {
		const blocked = await entitlementError(env, asset.organization_id, "monitoring_observations");
		if (blocked) return blocked;
	}
	const inspectionId = crypto.randomUUID();
	const reservation = contract ? await recordUsage(env, asset.organization_id, "monitoring_observations", inspectionId, now) : { ok: true as const, id: null };
	if (!reservation.ok) return fail(reservation.error, reservation.status);

	const policies = await loadEnabledPolicies(env, asset.organization_id);
	const evaluation = evaluateAiPolicies(policies, {
		categories: inspection.categories,
		direction: direction as InspectionDirection,
		shadow: aiAsset.is_shadow === 1,
		intentAlignment: "unknown"
	});
	const gateway = await loadGatewayConfig(env, asset.organization_id);
	const approved = await loadApprovedTargets(env, asset.organization_id, now);
	const { decision, enforcementApplied } = resolveDecision(evaluation.requested, inspection.categories.length > 0, {
		gateway,
		approvedTargets: approved.targets,
		approvedPolicies: approved.policies
	}, aiAsset.id, evaluation.matchedPolicyIds);

	try {
		await env.DB.prepare(
			"INSERT INTO ai_inspections (id, organization_id, asset_id, trace_ref, idempotency_key, direction, content_type, byte_size, redacted_excerpt, detected_categories_json, severity, risk_score, policy_decision, matched_policy_ids_json, enforcement_applied, source, created_at) " +
			"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
		).bind(
			inspectionId, asset.organization_id, aiAsset.id, traceRef, idempotencyKey, direction, contentType, inspection.byteSize,
			inspection.redactedExcerpt, JSON.stringify(inspection.categories), inspection.severity, inspection.riskScore, decision,
			JSON.stringify(evaluation.matchedPolicyIds), enforcementApplied ? 1 : 0, source, now
		).run();
	} catch {
		const replay = await env.DB.prepare(
			`SELECT ${INSPECTION_COLUMNS} FROM ai_inspections WHERE organization_id = ? AND idempotency_key = ?`
		).bind(asset.organization_id, idempotencyKey).first<AiInspectionRow>();
		if (replay) return json({ deduplicated: true, inspection: publicAiInspection(replay), decision: replay.policy_decision, enforcementApplied: replay.enforcement_applied === 1 });
		throw new Error("AI inspection insert failed");
	}

	let incident: { id: string; opened: boolean } | null = null;
	if (inspection.categories.length > 0 && severityRank(inspection.severity) >= 2) {
		const category = incidentCategoryFor(inspection.categories, aiAsset);
		const result = await upsertAiIncident(env, asset.organization_id, {
			dedupeKey: `inspection:${aiAsset.id}:${category}`,
			title: `AI ${category.replace(/_/g, " ")} detected on ${asset.name}`.slice(0, 200),
			description: `Inspection ${inspectionId} flagged ${inspection.categories.join(", ")} (severity ${inspection.severity}).`,
			category,
			severity: inspection.severity === "high" ? "high" : "medium",
			riskScore: inspection.riskScore,
			assetId: aiAsset.id,
			traceRef
		}, { now });
		incident = { id: result.id, opened: result.opened };
	}

	await recordAuditEvent(env, asset.organization_id, null, "ai.inspection_flagged", {
		inspection_id: inspectionId,
		asset_id: aiAsset.id,
		direction,
		severity: inspection.severity,
		risk_score: inspection.riskScore,
		categories: inspection.categories,
		policy_decision: decision
	}, { createdAt: now, queueOutbox: inspection.severity === "high" });
	if (enforcementApplied) {
		await recordAuditEvent(env, asset.organization_id, null, "ai.enforcement_applied", {
			inspection_id: inspectionId,
			asset_id: aiAsset.id,
			policy_decision: decision
		}, { createdAt: now, queueOutbox: true });
	}

	return json({
		inspection: {
			id: inspectionId,
			assetId: aiAsset.id,
			direction,
			contentType,
			byteSize: inspection.byteSize,
			detectedCategories: inspection.categories,
			signals: inspection.signals,
			severity: inspection.severity,
			riskScore: inspection.riskScore,
			policyDecision: decision,
			matchedPolicyIds: evaluation.matchedPolicyIds,
			enforcementApplied,
			redactedExcerpt: inspection.redactedExcerpt,
			createdAt: now
		},
		advisory: {
			requestedEnforcement: evaluation.requested,
			blockingAuthorized: gateway.mode === "enforce" && gateway.allow_blocking === 1,
			note: enforcementApplied ? "Enforcement applied under customer authorization and recorded human approval." : "Advisory only. No customer action was taken."
		},
		incident
	}, 201);
}

export async function listAiInspections(request: Request, env: Env, orgId: string): Promise<Response> {
	const url = new URL(request.url);
	const severity = url.searchParams.get("severity");
	const direction = url.searchParams.get("direction");
	const assetId = url.searchParams.get("assetId");
	const limit = parseLimit(url.searchParams.get("limit"), 100, 500);
	const clauses: string[] = ["organization_id = ?"];
	const binds: (string | number)[] = [orgId];
	if (severity && ["high", "medium", "low", "none"].includes(severity)) {
		clauses.push("severity = ?");
		binds.push(severity);
	}
	if (direction && (AI_INSPECTION_DIRECTIONS as readonly string[]).includes(direction)) {
		clauses.push("direction = ?");
		binds.push(direction);
	}
	if (assetId) {
		clauses.push("asset_id = ?");
		binds.push(assetId);
	}
	binds.push(limit);
	const rows = await env.DB.prepare(
		`SELECT ${INSPECTION_COLUMNS} FROM ai_inspections WHERE ${clauses.join(" AND ")} ORDER BY created_at DESC LIMIT ?`
	).bind(...binds).all<AiInspectionRow>();
	return json({ inspections: rows.results.map(publicAiInspection) });
}

export async function getAiInspection(env: Env, orgId: string, inspectionId: string): Promise<Response> {
	const row = await env.DB.prepare(`SELECT ${INSPECTION_COLUMNS} FROM ai_inspections WHERE id = ? AND organization_id = ?`).bind(inspectionId, orgId).first<AiInspectionRow>();
	return row ? json({ inspection: publicAiInspection(row) }) : fail("Inspection not found", 404);
}

// ---------------------------------------------------------------------------
// Gateway configuration
// ---------------------------------------------------------------------------

export async function getAiGateway(env: Env, orgId: string): Promise<Response> {
	const config = await loadGatewayConfig(env, orgId);
	return json({
		gateway: publicAiGatewayConfig(config),
		boundary: {
			readOnly: true,
			note: "AgentGuard inspects reported AI traffic and returns advisory decisions. It never executes customer tools or modifies customer systems. Blocking requires explicit customer authorization and a recorded human approval."
		}
	});
}

export async function updateAiGatewayConfig(request: Request, env: Env, orgId: string, session: SessionContext): Promise<Response> {
	if (session.viaApiKey) return fail("API keys cannot change the AI security gateway", 403);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	const current = await loadGatewayConfig(env, orgId);
	let mode = current.mode;
	if (input.mode !== undefined) {
		const next = asString(input.mode, 20);
		if (!next || !(AI_GATEWAY_MODES as readonly string[]).includes(next)) return fail("mode is invalid", 400);
		mode = next;
	}
	let mcpDenyByDefault = current.mcp_deny_by_default;
	if (input.mcpDenyByDefault !== undefined) {
		if (typeof input.mcpDenyByDefault !== "boolean") return fail("mcpDenyByDefault must be a boolean", 400);
		mcpDenyByDefault = input.mcpDenyByDefault ? 1 : 0;
	}
	let requireMcpAuth = current.require_mcp_auth;
	if (input.requireMcpAuth !== undefined) {
		if (typeof input.requireMcpAuth !== "boolean") return fail("requireMcpAuth must be a boolean", 400);
		requireMcpAuth = input.requireMcpAuth ? 1 : 0;
	}
	let allowBlocking = current.allow_blocking;
	if (input.allowBlocking !== undefined) {
		if (typeof input.allowBlocking !== "boolean") return fail("allowBlocking must be a boolean", 400);
		allowBlocking = input.allowBlocking ? 1 : 0;
	}
	if (allowBlocking === 1 && mode !== "enforce") return fail("mode must be enforce before blocking can be authorized", 400);
	const now = nowSeconds();
	const authorizedBy = allowBlocking === 1 ? session.user.id : null;
	const authorizedAt = allowBlocking === 1 ? (current.authorized_at ?? now) : null;
	await env.DB.prepare(
		"INSERT INTO ai_gateway_config (organization_id, mode, mcp_deny_by_default, require_mcp_auth, allow_blocking, authorized_by, authorized_at, created_at, updated_at) " +
		"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) " +
		"ON CONFLICT(organization_id) DO UPDATE SET mode = excluded.mode, mcp_deny_by_default = excluded.mcp_deny_by_default, require_mcp_auth = excluded.require_mcp_auth, allow_blocking = excluded.allow_blocking, authorized_by = excluded.authorized_by, authorized_at = excluded.authorized_at, updated_at = excluded.updated_at"
	).bind(orgId, mode, mcpDenyByDefault, requireMcpAuth, allowBlocking, allowBlocking === 1 ? authorizedBy : current.authorized_by, allowBlocking === 1 ? authorizedAt : current.authorized_at, current.created_at || now, now).run();
	await recordAuditEvent(env, orgId, session.user.id, "ai.gateway_config_updated", { mode, allow_blocking: allowBlocking === 1, mcp_deny_by_default: mcpDenyByDefault === 1 });
	const updated = await loadGatewayConfig(env, orgId);
	return json({ gateway: publicAiGatewayConfig(updated) });
}

// ---------------------------------------------------------------------------
// Enforcement approvals (human in the loop)
// ---------------------------------------------------------------------------

export async function listAiApprovals(request: Request, env: Env, orgId: string): Promise<Response> {
	const url = new URL(request.url);
	const status = url.searchParams.get("status");
	const clauses: string[] = ["organization_id = ?"];
	const binds: string[] = [orgId];
	if (status && ["pending", "approved", "denied", "expired"].includes(status)) {
		clauses.push("status = ?");
		binds.push(status);
	}
	const rows = await env.DB.prepare(
		`SELECT ${APPROVAL_COLUMNS} FROM ai_enforcement_approvals WHERE ${clauses.join(" AND ")} ORDER BY requested_at DESC LIMIT 200`
	).bind(...binds).all<AiEnforcementApprovalRow>();
	return json({ approvals: rows.results.map(publicAiApproval), actions: AI_APPROVAL_ACTIONS, targetTypes: AI_APPROVAL_TARGET_TYPES });
}

export async function requestAiApproval(request: Request, env: Env, orgId: string, session: SessionContext): Promise<Response> {
	if (session.viaApiKey) return fail("API keys cannot request enforcement approvals", 403);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	const action = asString(input.action, 30);
	if (!action || !(AI_APPROVAL_ACTIONS as readonly string[]).includes(action)) return fail("action is invalid", 400);
	const targetType = asString(input.targetType, 30);
	if (!targetType || !(AI_APPROVAL_TARGET_TYPES as readonly string[]).includes(targetType)) return fail("targetType is invalid", 400);
	const targetIdInput = asString(input.targetId, 200);
	const targetId = targetIdInput ? redactRuntimeText(targetIdInput) : null;
	if (!targetId) return fail("targetId of 1 to 200 characters is required", 400);
	const reasonInput = input.reason === undefined ? "" : asString(input.reason, 1000);
	if (reasonInput === null) return fail("reason must be 1 to 1000 characters", 400);
	const reason = redactRuntimeText(reasonInput);
	let expiresAt: number | null = null;
	if (input.expiresAt !== undefined && input.expiresAt !== null) {
		if (typeof input.expiresAt !== "number" || !Number.isInteger(input.expiresAt)) return fail("expiresAt must be an integer Unix timestamp", 400);
		expiresAt = input.expiresAt;
	}
	const now = nowSeconds();
	const id = crypto.randomUUID();
	await env.DB.prepare(
		"INSERT INTO ai_enforcement_approvals (id, organization_id, action, target_type, target_id, reason, status, requested_by, requested_at, decided_by, decided_at, decision_note, expires_at, created_at, updated_at) " +
		"VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, NULL, NULL, '', ?, ?, ?)"
	).bind(id, orgId, action, targetType, targetId, reason, session.user.id, now, expiresAt, now, now).run();
	await recordAuditEvent(env, orgId, session.user.id, "ai.approval_requested", { approval_id: id, action, target_type: targetType });
	const row = await env.DB.prepare(`SELECT ${APPROVAL_COLUMNS} FROM ai_enforcement_approvals WHERE id = ? AND organization_id = ?`).bind(id, orgId).first<AiEnforcementApprovalRow>();
	return row ? json({ approval: publicAiApproval(row) }, 201) : fail("Approval not found", 404);
}

export async function decideAiApproval(request: Request, env: Env, orgId: string, approvalId: string, session: SessionContext): Promise<Response> {
	if (session.viaApiKey) return fail("API keys cannot decide enforcement approvals", 403);
	const approval = await env.DB.prepare(`SELECT ${APPROVAL_COLUMNS} FROM ai_enforcement_approvals WHERE id = ? AND organization_id = ?`).bind(approvalId, orgId).first<AiEnforcementApprovalRow>();
	if (!approval) return fail("Approval not found", 404);
	if (approval.status !== "pending") return fail("This approval has already been decided", 409);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	const decision = asString(input.decision, 20);
	if (decision !== "approved" && decision !== "denied") return fail("decision must be approved or denied", 400);
	const noteInput = input.note === undefined ? "" : asString(input.note, 1000);
	if (noteInput === null) return fail("note must be 1 to 1000 characters", 400);
	const note = redactRuntimeText(noteInput);
	const now = nowSeconds();
	await env.DB.prepare(
		"UPDATE ai_enforcement_approvals SET status = ?, decided_by = ?, decided_at = ?, decision_note = ?, updated_at = ? WHERE id = ? AND organization_id = ? AND status = 'pending'"
	).bind(decision, session.user.id, now, note, now, approvalId, orgId).run();
	await recordAuditEvent(env, orgId, session.user.id, "ai.approval_decided", { approval_id: approvalId, decision, action: approval.action, target_type: approval.target_type });
	const row = await env.DB.prepare(`SELECT ${APPROVAL_COLUMNS} FROM ai_enforcement_approvals WHERE id = ? AND organization_id = ?`).bind(approvalId, orgId).first<AiEnforcementApprovalRow>();
	return row ? json({ approval: publicAiApproval(row) }) : fail("Approval not found", 404);
}

// ---------------------------------------------------------------------------
// Scheduled AI security sweep
// ---------------------------------------------------------------------------

const SCHEDULED_AI_INTERVAL_SECONDS = 900;
const ANOMALY_WINDOW_SECONDS = 3600;
const ANOMALY_FLAGGED_THRESHOLD = 25;

export interface ScheduledAiSecurityResult {
	ran: boolean;
	bucketStart: number;
	approvalsExpired: number;
	inspectionsRemoved: number;
	tracesRemoved: number;
	resolvedFindingsRemoved: number;
	closedIncidentsRemoved: number;
	decidedApprovalsRemoved: number;
	anomaliesOpened: number;
	failedOrganizations: number;
	completedAt: number;
}

/**
 * Periodic AI security sweep: expires stale enforcement approvals and opens a
 * deterministic anomaly incident when flagged inspection volume spikes for an
 * organization. Behavior is derived only from data AgentGuard already stores.
 */
export async function runScheduledAiSecurity(env: Env, now = nowSeconds()): Promise<ScheduledAiSecurityResult> {
	const bucketStart = now - (now % SCHEDULED_AI_INTERVAL_SECONDS);
	const result: ScheduledAiSecurityResult = { ran: false, bucketStart, approvalsExpired: 0, inspectionsRemoved: 0, tracesRemoved: 0, resolvedFindingsRemoved: 0, closedIncidentsRemoved: 0, decidedApprovalsRemoved: 0, anomaliesOpened: 0, failedOrganizations: 0, completedAt: now };
	const claimKey = `ai-scheduled:${bucketStart}`;
	const claim = await env.DB.prepare(
		"INSERT INTO rate_limits (key_hash, window_start, count, expires_at) VALUES (?, ?, 1, ?) ON CONFLICT(key_hash, window_start) DO NOTHING RETURNING count"
	).bind(await sha256Key(claimKey), bucketStart, bucketStart + SCHEDULED_AI_INTERVAL_SECONDS * 2).first<{ count: number }>();
	if (!claim) return result;
	result.ran = true;
	try {
		const expired = await env.DB.prepare(
			"UPDATE ai_enforcement_approvals SET status = 'expired', updated_at = ? WHERE status = 'pending' AND expires_at IS NOT NULL AND expires_at <= ?"
		).bind(now, now).run();
		result.approvalsExpired = expired.meta.changes ?? 0;
		const windowStart = now - ANOMALY_WINDOW_SECONDS;
		let lastOrganizationId = "";
		while (true) {
			const page = await env.DB.prepare(
				"SELECT id, ai_security_retention_days FROM organizations WHERE id > ? ORDER BY id LIMIT 100"
			).bind(lastOrganizationId).all<{ id: string; ai_security_retention_days: number }>();
			if (page.results.length === 0) break;
			for (const organization of page.results) {
				lastOrganizationId = organization.id;
				try {
					const retentionDays = Number.isInteger(organization.ai_security_retention_days)
						&& organization.ai_security_retention_days >= 1
						&& organization.ai_security_retention_days <= 3650
						? organization.ai_security_retention_days : 180;
					const retentionCutoff = now - retentionDays * 86400;
					const purged = await env.DB.batch([
						env.DB.prepare("DELETE FROM ai_inspections WHERE organization_id = ? AND created_at <= ?").bind(organization.id, retentionCutoff),
						env.DB.prepare("DELETE FROM ai_traces WHERE organization_id = ? AND created_at <= ?").bind(organization.id, retentionCutoff),
						env.DB.prepare("DELETE FROM ai_security_findings WHERE organization_id = ? AND status = 'resolved' AND updated_at <= ?").bind(organization.id, retentionCutoff),
						env.DB.prepare("DELETE FROM ai_incidents WHERE organization_id = ? AND status IN ('resolved', 'closed') AND updated_at <= ?").bind(organization.id, retentionCutoff),
						env.DB.prepare("DELETE FROM ai_enforcement_approvals WHERE organization_id = ? AND status IN ('approved', 'denied', 'expired') AND updated_at <= ?").bind(organization.id, retentionCutoff)
					]);
					const inspectionsRemoved = purged[0]?.meta.changes ?? 0;
					const tracesRemoved = purged[1]?.meta.changes ?? 0;
					const findingsRemoved = purged[2]?.meta.changes ?? 0;
					const incidentsRemoved = purged[3]?.meta.changes ?? 0;
					const approvalsRemoved = purged[4]?.meta.changes ?? 0;
					result.inspectionsRemoved += inspectionsRemoved;
					result.tracesRemoved += tracesRemoved;
					result.resolvedFindingsRemoved += findingsRemoved;
					result.closedIncidentsRemoved += incidentsRemoved;
					result.decidedApprovalsRemoved += approvalsRemoved;

					const flagged = await env.DB.prepare(
						"SELECT COUNT(*) AS count FROM ai_inspections WHERE organization_id = ? AND severity IN ('high', 'medium') AND created_at >= ?"
					).bind(organization.id, windowStart).first<{ count: number }>();
					const count = Number(flagged?.count ?? 0);
					if (count >= ANOMALY_FLAGGED_THRESHOLD) {
						const severity = anomalySeverityForCount(count, ANOMALY_FLAGGED_THRESHOLD);
						const opened = await upsertAiIncident(env, organization.id, {
							dedupeKey: "anomaly:inspection-spike",
							title: "Elevated AI inspection risk volume",
							description: `${count} flagged AI inspections in the last 60 minutes.`,
							category: "anomaly",
							severity,
							riskScore: severity === "high" ? 80 : severity === "medium" ? 55 : 30
						}, { now });
						if (opened.opened) result.anomaliesOpened += 1;
					}
					if (inspectionsRemoved || tracesRemoved || findingsRemoved || incidentsRemoved || approvalsRemoved) {
						await recordAuditEvent(env, organization.id, null, "ai.scheduled_retention_purged", {
							retention_days: retentionDays,
							inspections_removed: inspectionsRemoved,
							traces_removed: tracesRemoved,
							resolved_findings_removed: findingsRemoved,
							closed_incidents_removed: incidentsRemoved,
							decided_approvals_removed: approvalsRemoved
						}, { createdAt: now, queueOutbox: false });
					}
					await recordAuditEvent(env, organization.id, null, "ai.scheduled_sweep_completed", {
						bucket_start: bucketStart,
						flagged_inspections: count,
						retention_days: retentionDays
					}, { createdAt: now, queueOutbox: false, eventId: `ai-scheduled:${organization.id}:${bucketStart}`, idempotent: true });
				} catch (error) {
					result.failedOrganizations += 1;
					console.error(JSON.stringify({ event: "ai_scheduled_sweep_failed", bucketStart, errorName: error instanceof Error ? error.name : "UnknownError" }));
				}
			}
		}
		return result;
	} catch (error) {
		await env.DB.prepare("DELETE FROM rate_limits WHERE key_hash = ? AND window_start = ?").bind(await sha256Key(claimKey), bucketStart).run().catch(() => undefined);
		throw error;
	}
}

async function sha256Key(value: string): Promise<string> {
	const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
	return [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, "0")).join("");
}
