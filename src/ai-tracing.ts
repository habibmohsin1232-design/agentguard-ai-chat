import type { Env, SessionContext } from "./types";
import { asString, fail, isRecord, json, nowSeconds, readJsonBody, type JsonRecord } from "./http";
import { redactSecrets } from "./siem";
import { recordAuditEvent } from "./audit";
import { clampScore, parseJsonObject, parseLimit, riskSeverityForScore, severityRank } from "./ai-shared";
import { authenticateMonitoringIngest } from "./monitoring";
import { ensureAiAssetForMonitoringAsset, type AiAssetRow } from "./ai-inventory";

/**
 * Agent workflow and transaction tracing. Traces are reconstructed from
 * reported steps for investigation and forensic replay. Analysis is
 * deterministic and read-only; it never executes a customer tool.
 */

export const AI_TRACE_STEP_TYPES = ["request", "reasoning", "model_call", "retrieval", "tool_call", "mcp_call", "action", "response", "decision"] as const;
export const AI_TRACE_STATUSES = ["in_progress", "completed", "failed", "blocked", "unknown"] as const;
export const AI_INTENT_ALIGNMENTS = ["aligned", "drift", "scope_expansion", "unknown"] as const;
export const AI_TRACE_ACTOR_TYPES = ["agent", "user", "service", "unknown"] as const;

export type AiTraceStepType = (typeof AI_TRACE_STEP_TYPES)[number];

export interface AiTraceRow {
	id: string;
	organization_id: string;
	trace_ref: string;
	asset_id: string | null;
	actor_type: string;
	actor_ref: string | null;
	intent: string;
	status: string;
	step_count: number;
	tool_call_count: number;
	risk_score: number;
	risk_severity: string;
	intent_alignment: string;
	started_at: number;
	ended_at: number | null;
	summary: string;
	metadata_json: string;
	created_at: number;
}

export interface AiTraceStepRow {
	id: string;
	organization_id: string;
	trace_id: string;
	step_index: number;
	step_type: string;
	name: string;
	target: string;
	direction: string;
	risk_score: number;
	decision: string;
	redacted_evidence_json: string;
	occurred_at: number;
}

const TRACE_COLUMNS = "id, organization_id, trace_ref, asset_id, actor_type, actor_ref, intent, status, step_count, tool_call_count, risk_score, risk_severity, intent_alignment, started_at, ended_at, summary, metadata_json, created_at";
const STEP_COLUMNS = "id, organization_id, trace_id, step_index, step_type, name, target, direction, risk_score, decision, redacted_evidence_json, occurred_at";

export function publicAiTrace(row: AiTraceRow, steps?: AiTraceStepRow[]) {
	return {
		id: row.id,
		traceRef: row.trace_ref,
		assetId: row.asset_id,
		actorType: row.actor_type,
		actorRef: row.actor_ref,
		intent: row.intent,
		status: row.status,
		stepCount: row.step_count,
		toolCallCount: row.tool_call_count,
		riskScore: row.risk_score,
		riskSeverity: row.risk_severity,
		intentAlignment: row.intent_alignment,
		startedAt: row.started_at,
		endedAt: row.ended_at,
		summary: row.summary,
		metadata: parseJsonObject(row.metadata_json),
		createdAt: row.created_at,
		steps: steps ? steps.map(publicAiTraceStep) : undefined
	};
}

export function publicAiTraceStep(row: AiTraceStepRow) {
	return {
		stepIndex: row.step_index,
		stepType: row.step_type,
		name: row.name,
		target: row.target,
		direction: row.direction,
		riskScore: row.risk_score,
		decision: row.decision,
		evidence: parseJsonObject(row.redacted_evidence_json),
		occurredAt: row.occurred_at
	};
}

// ---------------------------------------------------------------------------
// Deterministic trace analysis
// ---------------------------------------------------------------------------

const PRIVILEGED_ACTIONS = /(?:^|[^a-z])(delete|drop|truncate|destroy|exec|execute|shell|sudo|admin|grant|revoke|disable|deploy|transfer|payment|wire|export|download|exfiltrate|write|create_user|add_member|rotate_key|impersonate)(?:[^a-z]|$)/i;
const READ_ONLY_INTENT = /\b(read|list|search|summari[sz]e|report|view|status|check|lookup|fetch|query|monitor|inspect|review|analy[sz]e)\b/i;
const HIGH_RISK_STEP_RISK = 60;
const FAILURE_STATUSES = new Set(["failed", "blocked"]);

export interface TraceStepInput {
	stepType: AiTraceStepType;
	name: string;
	target?: string;
	direction?: "inbound" | "outbound" | "internal";
	evidence?: JsonRecord;
	occurredAt?: number;
}

export interface TraceAnalysis {
	stepCount: number;
	toolCallCount: number;
	riskScore: number;
	riskSeverity: string;
	intentAlignment: "aligned" | "drift" | "scope_expansion" | "unknown";
	privilegedCount: number;
	steps: Array<{ stepIndex: number; riskScore: number; decision: string }>;
}

function isToolLike(stepType: string): boolean {
	return stepType === "tool_call" || stepType === "mcp_call" || stepType === "action";
}

/**
 * Analyzes a reported workflow: counts tool use, flags privileged actions, and
 * compares observed actions against the declared intent to detect drift or
 * privilege scope expansion.
 */
export function analyzeTrace(intent: string, steps: readonly TraceStepInput[], status = "completed"): TraceAnalysis {
	const normalizedIntent = intent.trim();
	const readOnlyIntent = normalizedIntent.length > 0 && READ_ONLY_INTENT.test(normalizedIntent);
	let toolCallCount = 0;
	let privilegedCount = 0;
	let privilegedOnReadOnly = 0;
	const stepResults: TraceAnalysis["steps"] = [];

	steps.forEach((step, index) => {
		const haystack = `${step.name} ${step.target ?? ""}`.trim();
		const privileged = isToolLike(step.stepType) && PRIVILEGED_ACTIONS.test(haystack);
		if (isToolLike(step.stepType)) toolCallCount++;
		if (privileged) {
			privilegedCount++;
			if (readOnlyIntent) privilegedOnReadOnly++;
		}
		const stepRisk = privileged ? HIGH_RISK_STEP_RISK : isToolLike(step.stepType) ? 20 : 0;
		stepResults.push({ stepIndex: index, riskScore: stepRisk, decision: privileged ? "warned" : "recorded" });
	});

	let intentAlignment: TraceAnalysis["intentAlignment"] = "unknown";
	if (normalizedIntent) {
		if (privilegedOnReadOnly > 0) intentAlignment = "scope_expansion";
		else if (privilegedCount > 0 && toolCallCount > 0 && steps.some(step => isToolLike(step.stepType) && !tokenOverlap(normalizedIntent, `${step.name} ${step.target ?? ""}`))) intentAlignment = "drift";
		else intentAlignment = "aligned";
	}

	let riskScore = toolCallCount * 6 + privilegedCount * 18;
	if (intentAlignment === "scope_expansion") riskScore += 35;
	else if (intentAlignment === "drift") riskScore += 20;
	if (FAILURE_STATUSES.has(status)) riskScore += 10;
	riskScore = clampScore(riskScore);

	return {
		stepCount: steps.length,
		toolCallCount,
		riskScore,
		riskSeverity: riskSeverityForScore(riskScore),
		intentAlignment,
		privilegedCount,
		steps: stepResults
	};
}

function tokenOverlap(a: string, b: string): boolean {
	const tokens = (value: string) => new Set(value.toLowerCase().match(/[a-z0-9]{3,}/g) ?? []);
	const intentTokens = tokens(a);
	for (const token of tokens(b)) if (intentTokens.has(token)) return true;
	return false;
}

interface ParsedTraceInput {
	traceRef: string;
	intent: string;
	status: string;
	actorType: string;
	actorRef: string | null;
	startedAt: number;
	endedAt: number | null;
	summary: string;
	metadataJson: string;
	steps: TraceStepInput[];
}

const MAX_STEPS = 500;
const MAX_STEP_NAME = 200;
const MAX_TARGET = 400;

function redactTraceText(value: string): string {
	const redacted = redactSecrets(value);
	return typeof redacted === "string" ? redacted : "[REDACTED]";
}

function parseTraceInput(input: JsonRecord): ParsedTraceInput | Response {
	const traceRefInput = asString(input.traceRef, 200);
	const traceRef = traceRefInput ? redactTraceText(traceRefInput) : null;
	if (!traceRef) return fail("traceRef of 1 to 200 characters is required", 400);
	const intentInput = input.intent === undefined ? "" : asString(input.intent, 500);
	const intent = intentInput === null ? null : redactTraceText(intentInput);
	if (intent === null) return fail("intent must be 1 to 500 characters", 400);
	const status = input.status === undefined ? "completed" : asString(input.status, 20);
	if (!status || !(AI_TRACE_STATUSES as readonly string[]).includes(status)) return fail("status is invalid", 400);
	const actorType = input.actorType === undefined ? "agent" : asString(input.actorType, 20);
	if (!actorType || !(AI_TRACE_ACTOR_TYPES as readonly string[]).includes(actorType)) return fail("actorType is invalid", 400);
	const actorRefInput = input.actorRef === undefined ? null : asString(input.actorRef, 200);
	const actorRef = actorRefInput === null ? null : redactTraceText(actorRefInput);
	const now = nowSeconds();
	const startedAt = input.startedAt === undefined ? now : input.startedAt;
	if (typeof startedAt !== "number" || !Number.isInteger(startedAt)) return fail("startedAt must be an integer Unix timestamp", 400);
	let endedAt: number | null = null;
	if (input.endedAt !== undefined && input.endedAt !== null) {
		if (typeof input.endedAt !== "number" || !Number.isInteger(input.endedAt)) return fail("endedAt must be an integer Unix timestamp", 400);
		endedAt = input.endedAt;
	}
	const summaryInput = input.summary === undefined ? "" : asString(input.summary, 1000);
	const summary = summaryInput === null ? null : redactTraceText(summaryInput);
	if (summary === null) return fail("summary must be 1 to 1000 characters", 400);
	let metadataJson = "{}";
	if (input.metadata !== undefined) {
		if (!isRecord(input.metadata)) return fail("metadata must be a JSON object", 400);
		metadataJson = JSON.stringify(redactSecrets(input.metadata));
		if (new TextEncoder().encode(metadataJson).byteLength > 16384) return fail("metadata is too large", 413);
	}
	const rawSteps = input.steps;
	if (!Array.isArray(rawSteps)) return fail("steps must be an array", 400);
	if (rawSteps.length > MAX_STEPS) return fail(`steps must contain at most ${MAX_STEPS} entries`, 413);
	const steps: TraceStepInput[] = [];
	for (const entry of rawSteps) {
		if (!isRecord(entry)) return fail("each step must be a JSON object", 400);
		const stepType = asString(entry.stepType, 20);
		if (!stepType || !(AI_TRACE_STEP_TYPES as readonly string[]).includes(stepType)) return fail("stepType is invalid", 400);
		const nameInput = asString(entry.name, MAX_STEP_NAME);
		const name = nameInput ? redactTraceText(nameInput) : null;
		if (!name) return fail("each step requires a name of 1 to 200 characters", 400);
		const targetInput = entry.target === undefined ? "" : asString(entry.target, MAX_TARGET);
		const target = targetInput === null ? null : redactTraceText(targetInput);
		if (target === null) return fail("step target must be 1 to 400 characters", 400);
		const direction = entry.direction === undefined ? "internal" : asString(entry.direction, 20);
		if (!direction || !["inbound", "outbound", "internal"].includes(direction)) return fail("step direction is invalid", 400);
		let evidence: JsonRecord | undefined;
		if (entry.evidence !== undefined) {
			if (!isRecord(entry.evidence)) return fail("step evidence must be a JSON object", 400);
			evidence = redactSecrets(entry.evidence) as JsonRecord;
		}
		const occurredAt = entry.occurredAt === undefined ? now : entry.occurredAt;
		if (typeof occurredAt !== "number" || !Number.isInteger(occurredAt)) return fail("step occurredAt must be an integer Unix timestamp", 400);
		steps.push({ stepType: stepType as AiTraceStepType, name, target: target ?? "", direction: direction as TraceStepInput["direction"], evidence, occurredAt });
	}
	return {
		traceRef,
		intent: intent ?? "",
		status,
		actorType,
		actorRef,
		startedAt,
		endedAt,
		summary: summary ?? "",
		metadataJson,
		steps
	};
}

/**
 * Persists a trace and its steps. Re-ingesting the same traceRef replaces the
 * stored steps so the newest reconstruction wins, keeping a single row per ref.
 */
export async function recordAiTrace(
	env: Env,
	orgId: string,
	parsed: ParsedTraceInput,
	options: { assetId?: string | null; actorUserId?: string | null; now?: number } = {}
): Promise<{ traceId: string; analysis: TraceAnalysis }> {
	const now = options.now ?? nowSeconds();
	const analysis = analyzeTrace(parsed.intent, parsed.steps, parsed.status);
	const existing = await env.DB.prepare("SELECT id FROM ai_traces WHERE organization_id = ? AND trace_ref = ?").bind(orgId, parsed.traceRef).first<{ id: string }>();
	const traceId = existing?.id ?? crypto.randomUUID();
	const statements = [];
	if (existing) {
		statements.push(
			env.DB.prepare("DELETE FROM ai_trace_steps WHERE organization_id = ? AND trace_id = ?").bind(orgId, traceId)
		);
		statements.push(
			env.DB.prepare(
				"UPDATE ai_traces SET asset_id = ?, actor_type = ?, actor_ref = ?, intent = ?, status = ?, step_count = ?, tool_call_count = ?, risk_score = ?, risk_severity = ?, intent_alignment = ?, started_at = ?, ended_at = ?, summary = ?, metadata_json = ? WHERE id = ? AND organization_id = ?"
			).bind(options.assetId ?? null, parsed.actorType, parsed.actorRef, parsed.intent, parsed.status, analysis.stepCount, analysis.toolCallCount, analysis.riskScore, analysis.riskSeverity, analysis.intentAlignment, parsed.startedAt, parsed.endedAt, parsed.summary, parsed.metadataJson, traceId, orgId)
		);
	} else {
		statements.push(
			env.DB.prepare(
				"INSERT INTO ai_traces (id, organization_id, trace_ref, asset_id, actor_type, actor_ref, intent, status, step_count, tool_call_count, risk_score, risk_severity, intent_alignment, started_at, ended_at, summary, metadata_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
			).bind(traceId, orgId, parsed.traceRef, options.assetId ?? null, parsed.actorType, parsed.actorRef, parsed.intent, parsed.status, analysis.stepCount, analysis.toolCallCount, analysis.riskScore, analysis.riskSeverity, analysis.intentAlignment, parsed.startedAt, parsed.endedAt, parsed.summary, parsed.metadataJson, now)
		);
	}
	parsed.steps.forEach((step, index) => {
		const stepResult = analysis.steps[index];
		statements.push(
			env.DB.prepare(
				"INSERT INTO ai_trace_steps (id, organization_id, trace_id, step_index, step_type, name, target, direction, risk_score, decision, redacted_evidence_json, occurred_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
			).bind(crypto.randomUUID(), orgId, traceId, index, step.stepType, step.name, step.target ?? "", step.direction ?? "internal", stepResult?.riskScore ?? 0, stepResult?.decision ?? "recorded", JSON.stringify(step.evidence ?? {}), step.occurredAt ?? now)
		);
	});
	await env.DB.batch(statements);
	return { traceId, analysis };
}

export async function listAiTraces(request: Request, env: Env, orgId: string): Promise<Response> {
	const url = new URL(request.url);
	const assetId = url.searchParams.get("assetId");
	const severity = url.searchParams.get("severity");
	const limit = parseLimit(url.searchParams.get("limit"), 100, 500);
	const clauses: string[] = ["organization_id = ?"];
	const binds: (string | number)[] = [orgId];
	if (assetId) {
		clauses.push("asset_id = ?");
		binds.push(assetId);
	}
	if (severity && ["high", "medium", "low", "none"].includes(severity)) {
		clauses.push("risk_severity = ?");
		binds.push(severity);
	}
	binds.push(limit);
	const rows = await env.DB.prepare(
		`SELECT ${TRACE_COLUMNS} FROM ai_traces WHERE ${clauses.join(" AND ")} ORDER BY started_at DESC LIMIT ?`
	).bind(...binds).all<AiTraceRow>();
	return json({ traces: rows.results.map(row => publicAiTrace(row)) });
}

export async function getAiTrace(env: Env, orgId: string, traceId: string): Promise<Response> {
	const trace = await env.DB.prepare(`SELECT ${TRACE_COLUMNS} FROM ai_traces WHERE id = ? AND organization_id = ?`).bind(traceId, orgId).first<AiTraceRow>();
	if (!trace) return fail("Trace not found", 404);
	const steps = await env.DB.prepare(
		`SELECT ${STEP_COLUMNS} FROM ai_trace_steps WHERE organization_id = ? AND trace_id = ? ORDER BY step_index`
	).bind(orgId, traceId).all<AiTraceStepRow>();
	return json({ trace: publicAiTrace(trace, steps.results) });
}

export async function createAiTrace(request: Request, env: Env, orgId: string, session: SessionContext): Promise<Response> {
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	const parsed = parseTraceInput(input);
	if (parsed instanceof Response) return parsed;
	const assetId = input.assetId === undefined ? null : asString(input.assetId, 200);
	if (assetId) {
		const asset = await env.DB.prepare("SELECT id FROM ai_assets WHERE id = ? AND organization_id = ?").bind(assetId, orgId).first<{ id: string }>();
		if (!asset) return fail("AI asset not found", 404);
	}
	const { traceId, analysis } = await recordAiTrace(env, orgId, parsed, { assetId, actorUserId: session.user.id });
	await recordAuditEvent(env, orgId, session.user.id, "ai.trace_recorded", { trace_id: traceId, risk_severity: analysis.riskSeverity, intent_alignment: analysis.intentAlignment });
	const trace = await env.DB.prepare(`SELECT ${TRACE_COLUMNS} FROM ai_traces WHERE id = ? AND organization_id = ?`).bind(traceId, orgId).first<AiTraceRow>();
	const steps = await env.DB.prepare(`SELECT ${STEP_COLUMNS} FROM ai_trace_steps WHERE organization_id = ? AND trace_id = ? ORDER BY step_index`).bind(orgId, traceId).all<AiTraceStepRow>();
	return json({ trace: trace ? publicAiTrace(trace, steps.results) : null, analysis }, 201);
}

export async function deleteAiTrace(env: Env, orgId: string, traceId: string, session: SessionContext): Promise<Response> {
	const trace = await env.DB.prepare("SELECT id FROM ai_traces WHERE id = ? AND organization_id = ?").bind(traceId, orgId).first<{ id: string }>();
	if (!trace) return fail("Trace not found", 404);
	await env.DB.prepare("DELETE FROM ai_traces WHERE id = ? AND organization_id = ?").bind(traceId, orgId).run();
	await recordAuditEvent(env, orgId, session.user.id, "ai.trace_deleted", { trace_id: traceId });
	return json({ deleted: true, traceId });
}

export interface AiTraceIngestResult {
	traceId: string;
	asset: AiAssetRow;
	analysis: TraceAnalysis;
}

/**
 * Machine ingestion of a workflow trace, authenticated with the existing
 * per-asset monitoring ingest credential (agm_). The trace is linked to the AI
 * inventory row for that monitoring asset.
 */
export async function ingestAiTrace(request: Request, env: Env): Promise<Response> {
	const asset = await authenticateMonitoringIngest(request, env);
	if (!asset) return fail("Invalid AI ingest credential", 401);
	const input = await readJsonBody(request, 128 * 1024);
	if (input instanceof Response) return input;
	const parsed = parseTraceInput(input);
	if (parsed instanceof Response) return parsed;
	const now = nowSeconds();
	const aiAsset = await ensureAiAssetForMonitoringAsset(env, { id: asset.id, organization_id: asset.organization_id, name: asset.name, asset_type: asset.asset_type, environment: asset.environment }, now);
	const { traceId, analysis } = await recordAiTrace(env, asset.organization_id, parsed, { assetId: aiAsset.id, now });
	if (severityRank(analysis.riskSeverity) >= 2) {
		await recordAuditEvent(env, asset.organization_id, null, "ai.trace_high_risk", {
			trace_id: traceId,
			asset_id: aiAsset.id,
			risk_severity: analysis.riskSeverity,
			intent_alignment: analysis.intentAlignment
		});
	}
	return json({ traceId, assetId: aiAsset.id, analysis }, 201);
}
