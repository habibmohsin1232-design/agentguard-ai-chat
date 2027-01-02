import type { Env, SessionContext } from "./types";
import { asString, fail, json, nowSeconds, readJsonBody } from "./http";
import { recordAuditEvent } from "./audit";
import { redactSecrets } from "./siem";
import { clampScore, highestSeverity, parseLimit, parseStringArray, severityRank } from "./ai-shared";
import { publicAiAsset, publicAiFinding, type AiAssetRow, type AiFindingRow } from "./ai-inventory";
import { publicAiTrace, type AiTraceRow, type AiTraceStepRow } from "./ai-tracing";

/**
 * AI security incident detection, investigation, and forensic evidence. One
 * active incident exists per organization and dedupe key; resolved and closed
 * incidents remain as history. Investigation actions append an immutable
 * timeline entry, never overwriting prior evidence.
 */

export const AI_INCIDENT_CATEGORIES = ["prompt_injection", "jailbreak", "data_exposure", "tool_abuse", "mcp_risk", "intent_drift", "shadow_ai", "policy_violation", "anomaly", "other"] as const;
export const AI_INCIDENT_STATUSES = ["open", "investigating", "contained", "resolved", "closed"] as const;
export const AI_INCIDENT_ACTIVE_STATUSES = ["open", "investigating", "contained"] as const;
export const AI_INCIDENT_SEVERITIES = ["high", "medium", "low"] as const;

export type AiIncidentStatus = (typeof AI_INCIDENT_STATUSES)[number];
export type AiIncidentCategory = (typeof AI_INCIDENT_CATEGORIES)[number];

export interface AiIncidentRow {
	id: string;
	organization_id: string;
	dedupe_key: string;
	title: string;
	description: string;
	category: string;
	severity: string;
	status: string;
	asset_id: string | null;
	trace_ref: string | null;
	risk_score: number;
	assignee_user_id: string | null;
	first_seen_at: number;
	last_seen_at: number;
	occurrence_count: number;
	created_by: string | null;
	created_at: number;
	updated_at: number;
}

export interface AiIncidentHistoryRow {
	id: string;
	organization_id: string;
	incident_id: string;
	actor_user_id: string | null;
	action: string;
	from_status: string | null;
	to_status: string | null;
	note: string;
	created_at: number;
}

const INCIDENT_COLUMNS = "id, organization_id, dedupe_key, title, description, category, severity, status, asset_id, trace_ref, risk_score, assignee_user_id, first_seen_at, last_seen_at, occurrence_count, created_by, created_at, updated_at";
const HISTORY_COLUMNS = "id, organization_id, incident_id, actor_user_id, action, from_status, to_status, note, created_at";

function redactIncidentText(value: string): string {
	const redacted = redactSecrets(value);
	return typeof redacted === "string" ? redacted : "[REDACTED]";
}

export function publicAiIncident(row: AiIncidentRow) {
	return {
		id: row.id,
		dedupeKey: row.dedupe_key,
		title: row.title,
		description: row.description,
		category: row.category,
		severity: row.severity,
		status: row.status,
		assetId: row.asset_id,
		traceRef: row.trace_ref,
		riskScore: row.risk_score,
		assigneeUserId: row.assignee_user_id,
		firstSeenAt: row.first_seen_at,
		lastSeenAt: row.last_seen_at,
		occurrenceCount: row.occurrence_count,
		createdAt: row.created_at,
		updatedAt: row.updated_at
	};
}

export function publicAiIncidentHistory(row: AiIncidentHistoryRow) {
	return {
		id: row.id,
		actorUserId: row.actor_user_id,
		action: row.action,
		fromStatus: row.from_status,
		toStatus: row.to_status,
		note: row.note,
		createdAt: row.created_at
	};
}

export interface AiIncidentInput {
	dedupeKey: string;
	title: string;
	description?: string;
	category: AiIncidentCategory;
	severity: "high" | "medium" | "low";
	riskScore?: number;
	assetId?: string | null;
	traceRef?: string | null;
}

/**
 * Opens or updates a deduplicated incident. Returns whether the incident was
 * newly opened so callers can emit a single alert on the opening edge.
 */
export async function upsertAiIncident(
	env: Env,
	orgId: string,
	input: AiIncidentInput,
	options: { actorId?: string | null; now?: number; queueOutbox?: boolean } = {}
): Promise<{ id: string; opened: boolean; status: string; severity: string; occurrenceCount: number }> {
	const now = options.now ?? nowSeconds();
	const dedupeKey = redactIncidentText(input.dedupeKey).slice(0, 120);
	const riskScore = clampScore(input.riskScore ?? severityRank(input.severity) * 30);
	const active = await env.DB.prepare(
		`SELECT ${INCIDENT_COLUMNS} FROM ai_incidents WHERE organization_id = ? AND dedupe_key = ? AND status IN ('open', 'investigating', 'contained')`
	).bind(orgId, dedupeKey).first<AiIncidentRow>();
	if (active) {
		const severity = severityRank(input.severity) > severityRank(active.severity) ? input.severity : active.severity;
		await env.DB.batch([
			env.DB.prepare(
				"UPDATE ai_incidents SET last_seen_at = ?, occurrence_count = occurrence_count + 1, severity = ?, risk_score = MAX(risk_score, ?), updated_at = ? WHERE id = ? AND organization_id = ?"
			).bind(now, severity, riskScore, now, active.id, orgId),
			env.DB.prepare(
				`INSERT INTO ai_incident_history (${HISTORY_COLUMNS}) VALUES (?, ?, ?, NULL, 'observed', ?, ?, ?, ?)`
			).bind(crypto.randomUUID(), orgId, active.id, active.status, active.status, `Observed again (${redactIncidentText(input.title)})`.slice(0, 1000), now)
		]);
		return { id: active.id, opened: false, status: active.status, severity, occurrenceCount: active.occurrence_count + 1 };
	}
	const id = crypto.randomUUID();
	try {
		await env.DB.batch([
			env.DB.prepare(
				`INSERT INTO ai_incidents (${INCIDENT_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, NULL, ?, ?, 1, ?, ?, ?)`
			).bind(id, orgId, dedupeKey, redactIncidentText(input.title).slice(0, 200), redactIncidentText(input.description ?? "").slice(0, 1000), input.category, input.severity, input.assetId ?? null, input.traceRef ? redactIncidentText(input.traceRef) : null, riskScore, now, now, options.actorId ?? null, now, now),
			env.DB.prepare(
				`INSERT INTO ai_incident_history (${HISTORY_COLUMNS}) VALUES (?, ?, ?, ?, 'opened', NULL, 'open', ?, ?)`
			).bind(crypto.randomUUID(), orgId, id, options.actorId ?? null, redactIncidentText(input.title).slice(0, 1000), now)
		]);
	} catch {
		// A concurrent transaction may have opened the same dedupe key first.
		const replay = await env.DB.prepare(
			`SELECT ${INCIDENT_COLUMNS} FROM ai_incidents WHERE organization_id = ? AND dedupe_key = ? AND status IN ('open', 'investigating', 'contained')`
		).bind(orgId, dedupeKey).first<AiIncidentRow>();
		if (replay) return { id: replay.id, opened: false, status: replay.status, severity: replay.severity, occurrenceCount: replay.occurrence_count };
		throw new Error("AI incident creation failed");
	}
	await recordAuditEvent(env, orgId, options.actorId ?? null, "ai.incident_opened", {
		incident_id: id,
		category: input.category,
		severity: input.severity,
		risk_score: riskScore
	}, { createdAt: now, queueOutbox: options.queueOutbox !== false });
	return { id, opened: true, status: "open", severity: input.severity, occurrenceCount: 1 };
}

export async function listAiIncidents(request: Request, env: Env, orgId: string): Promise<Response> {
	const url = new URL(request.url);
	const status = url.searchParams.get("status");
	const severity = url.searchParams.get("severity");
	const category = url.searchParams.get("category");
	const activeOnly = url.searchParams.get("active");
	const limit = parseLimit(url.searchParams.get("limit"), 100, 500);
	const clauses: string[] = ["organization_id = ?"];
	const binds: (string | number)[] = [orgId];
	if (status && (AI_INCIDENT_STATUSES as readonly string[]).includes(status)) {
		clauses.push("status = ?");
		binds.push(status);
	} else if (activeOnly === "true") {
		clauses.push("status IN ('open', 'investigating', 'contained')");
	}
	if (severity && (AI_INCIDENT_SEVERITIES as readonly string[]).includes(severity)) {
		clauses.push("severity = ?");
		binds.push(severity);
	}
	if (category && (AI_INCIDENT_CATEGORIES as readonly string[]).includes(category)) {
		clauses.push("category = ?");
		binds.push(category);
	}
	binds.push(limit);
	const rows = await env.DB.prepare(
		`SELECT ${INCIDENT_COLUMNS} FROM ai_incidents WHERE ${clauses.join(" AND ")} ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, last_seen_at DESC LIMIT ?`
	).bind(...binds).all<AiIncidentRow>();
	return json({ incidents: rows.results.map(publicAiIncident), categories: AI_INCIDENT_CATEGORIES, statuses: AI_INCIDENT_STATUSES });
}

export async function getAiIncident(env: Env, orgId: string, incidentId: string): Promise<Response> {
	const incident = await env.DB.prepare(`SELECT ${INCIDENT_COLUMNS} FROM ai_incidents WHERE id = ? AND organization_id = ?`).bind(incidentId, orgId).first<AiIncidentRow>();
	if (!incident) return fail("Incident not found", 404);
	const history = await env.DB.prepare(
		`SELECT ${HISTORY_COLUMNS} FROM ai_incident_history WHERE organization_id = ? AND incident_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 200`
	).bind(orgId, incidentId).all<AiIncidentHistoryRow>();
	return json({ incident: publicAiIncident(incident), history: history.results.map(publicAiIncidentHistory) });
}

export async function investigateAiIncident(request: Request, env: Env, orgId: string, incidentId: string, session: SessionContext): Promise<Response> {
	const incident = await env.DB.prepare(`SELECT ${INCIDENT_COLUMNS} FROM ai_incidents WHERE id = ? AND organization_id = ?`).bind(incidentId, orgId).first<AiIncidentRow>();
	if (!incident) return fail("Incident not found", 404);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	const noteInput = input.note === undefined ? null : asString(input.note, 1000);
	const note = noteInput === null ? null : redactIncidentText(noteInput);
	if (input.note !== undefined && note === null) return fail("note must be 1 to 1000 characters", 400);
	const now = nowSeconds();
	const statements = [];

	let toStatus = incident.status;
	if (input.status !== undefined) {
		const next = asString(input.status, 20);
		if (!next || !(AI_INCIDENT_STATUSES as readonly string[]).includes(next)) return fail("status is invalid", 400);
		if (next !== incident.status) {
			toStatus = next;
			statements.push(
				env.DB.prepare("UPDATE ai_incidents SET status = ?, updated_at = ? WHERE id = ? AND organization_id = ?").bind(next, now, incidentId, orgId)
			);
			const action = (AI_INCIDENT_ACTIVE_STATUSES as readonly string[]).includes(next)
				? "status_changed"
				: next === "contained" ? "contained" : next === "resolved" ? "resolved" : "closed";
			statements.push(
				env.DB.prepare(`INSERT INTO ai_incident_history (${HISTORY_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
					.bind(crypto.randomUUID(), orgId, incidentId, session.user.id, action, incident.status, next, (note ?? `Status set to ${next}`).slice(0, 1000), now)
			);
		}
	}

	if (input.assigneeUserId !== undefined) {
		const assignee = asString(input.assigneeUserId, 64);
		if (assignee) {
			const member = await env.DB.prepare("SELECT 1 AS present FROM organization_members WHERE organization_id = ? AND user_id = ?").bind(orgId, assignee).first<{ present: number }>();
			if (!member) return fail("Assignee is not a member of this organization", 400);
			statements.push(
				env.DB.prepare("UPDATE ai_incidents SET assignee_user_id = ?, updated_at = ? WHERE id = ? AND organization_id = ?").bind(assignee, now, incidentId, orgId)
			);
			statements.push(
				env.DB.prepare(`INSERT INTO ai_incident_history (${HISTORY_COLUMNS}) VALUES (?, ?, ?, ?, 'assigned', ?, ?, ?, ?)`)
					.bind(crypto.randomUUID(), orgId, incidentId, session.user.id, incident.status, toStatus, `Assigned to ${assignee}`.slice(0, 1000), now)
			);
		}
	}

	if (input.note !== undefined && input.status === undefined) {
		statements.push(
			env.DB.prepare(`INSERT INTO ai_incident_history (${HISTORY_COLUMNS}) VALUES (?, ?, ?, ?, 'investigation_note', ?, ?, ?, ?)`)
				.bind(crypto.randomUUID(), orgId, incidentId, session.user.id, incident.status, incident.status, note, now)
		);
	}

	if (!statements.length) return fail("No investigation change supplied", 400);
	await env.DB.batch(statements);
	await recordAuditEvent(env, orgId, session.user.id, "ai.incident_investigated", {
		incident_id: incidentId,
		from_status: incident.status,
		to_status: toStatus
	});
	const updated = await env.DB.prepare(`SELECT ${INCIDENT_COLUMNS} FROM ai_incidents WHERE id = ? AND organization_id = ?`).bind(incidentId, orgId).first<AiIncidentRow>();
	const history = await env.DB.prepare(
		`SELECT ${HISTORY_COLUMNS} FROM ai_incident_history WHERE organization_id = ? AND incident_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 200`
	).bind(orgId, incidentId).all<AiIncidentHistoryRow>();
	return json({ incident: updated ? publicAiIncident(updated) : null, history: history.results.map(publicAiIncidentHistory) });
}

/**
 * Forensic bundle for an incident: the incident, its investigation timeline,
 * the linked AI asset and posture findings, the linked trace with steps, and
 * any enforcement approvals. All content is already redacted at rest.
 */
export async function getAiIncidentForensics(env: Env, orgId: string, incidentId: string): Promise<Response> {
	const incident = await env.DB.prepare(`SELECT ${INCIDENT_COLUMNS} FROM ai_incidents WHERE id = ? AND organization_id = ?`).bind(incidentId, orgId).first<AiIncidentRow>();
	if (!incident) return fail("Incident not found", 404);
	const history = await env.DB.prepare(
		`SELECT ${HISTORY_COLUMNS} FROM ai_incident_history WHERE organization_id = ? AND incident_id = ? ORDER BY created_at ASC, rowid ASC`
	).bind(orgId, incidentId).all<AiIncidentHistoryRow>();

	let asset: AiAssetRow | null = null;
	let findings: AiFindingRow[] = [];
	if (incident.asset_id) {
		asset = await env.DB.prepare(
			"SELECT id, organization_id, fingerprint, name, asset_kind, vendor, environment, discovery_source, owner_email, owner_name, sanctioned, is_shadow, risk_score, risk_severity, data_classes_json, capabilities_json, metadata_json, state, first_seen_at, last_seen_at, created_by, created_at, updated_at FROM ai_assets WHERE id = ? AND organization_id = ?"
		).bind(incident.asset_id, orgId).first<AiAssetRow>();
		const findingRows = await env.DB.prepare(
			"SELECT id, organization_id, asset_id, rule_id, category, title, severity, evidence, recommendation, status, first_seen_at, last_seen_at, created_at, updated_at FROM ai_security_findings WHERE organization_id = ? AND asset_id = ? ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END"
		).bind(orgId, incident.asset_id).all<AiFindingRow>();
		findings = findingRows.results;
	}

	let trace: AiTraceRow | null = null;
	let steps: AiTraceStepRow[] = [];
	if (incident.trace_ref) {
		trace = await env.DB.prepare(
			"SELECT id, organization_id, trace_ref, asset_id, actor_type, actor_ref, intent, status, step_count, tool_call_count, risk_score, risk_severity, intent_alignment, started_at, ended_at, summary, metadata_json, created_at FROM ai_traces WHERE organization_id = ? AND trace_ref = ?"
		).bind(orgId, incident.trace_ref).first<AiTraceRow>();
		if (trace) {
			const stepRows = await env.DB.prepare(
				"SELECT id, organization_id, trace_id, step_index, step_type, name, target, direction, risk_score, decision, redacted_evidence_json, occurred_at FROM ai_trace_steps WHERE organization_id = ? AND trace_id = ? ORDER BY step_index"
			).bind(orgId, trace.id).all<AiTraceStepRow>();
			steps = stepRows.results;
		}
	}

	const inspections = await env.DB.prepare(
		"SELECT id, direction, severity, risk_score, policy_decision, detected_categories_json, redacted_excerpt, created_at FROM ai_inspections WHERE organization_id = ? AND ((trace_ref IS NOT NULL AND trace_ref = ?) OR (asset_id IS NOT NULL AND asset_id = ?)) ORDER BY created_at DESC LIMIT 100"
	).bind(orgId, incident.trace_ref ?? "", incident.asset_id ?? "").all<{ id: string; direction: string; severity: string; risk_score: number; policy_decision: string; detected_categories_json: string; redacted_excerpt: string; created_at: number }>();

	const approvals = await env.DB.prepare(
		"SELECT id, action, target_type, target_id, reason, status, requested_by, requested_at, decided_by, decided_at, decision_note FROM ai_enforcement_approvals WHERE organization_id = ? AND target_type = 'incident' AND target_id = ? ORDER BY requested_at DESC"
	).bind(orgId, incidentId).all<Record<string, unknown>>();

	const overallSeverity = highestSeverity([incident.severity, findings.length ? findings[0].severity : "none"]);
	await recordAuditEvent(env, orgId, null, "ai.forensics_exported", { incident_id: incidentId, category: incident.category, severity: incident.severity });
	return json({
		incident: publicAiIncident(incident),
		overallSeverity,
		timeline: history.results.map(publicAiIncidentHistory),
		asset: asset ? publicAiAsset(asset) : null,
		findings: findings.map(publicAiFinding),
		trace: trace ? publicAiTrace(trace, steps) : null,
		inspections: inspections.results.map(row => ({
			id: row.id,
			direction: row.direction,
			severity: row.severity,
			riskScore: row.risk_score,
			policyDecision: row.policy_decision,
			detectedCategories: parseStringArray(row.detected_categories_json),
			redactedExcerpt: row.redacted_excerpt,
			createdAt: row.created_at
		})),
		approvals: approvals.results,
		generatedAt: nowSeconds()
	});
}

/** Deterministic behavioral anomaly signal used by the scheduled sweep. */
export function anomalySeverityForCount(count: number, threshold: number): "high" | "medium" | "low" {
	if (count >= threshold * 3) return "high";
	if (count >= threshold * 2) return "medium";
	return "low";
}
