import type { Env, SessionContext } from "./types";
import { asString, fail, isRecord, json, nowSeconds, readJsonBody, type JsonRecord } from "./http";
import { randomToken, sha256 } from "./security";
import { recordAuditEvent } from "./audit";
import { dispatchSecurityAlert } from "./alerts";
import { assessAgentConfig } from "./assessment";
import { runAiSecurityAssessment } from "./ai";
import { redactSecrets } from "./siem";
import { entitlementError, loadContract, recordUsage, releaseUsage } from "./contracts";

const ASSET_TYPES = ["ai_agent", "model_endpoint", "mcp_server", "tool", "application", "other"] as const;
const ENVIRONMENTS = ["production", "staging", "development", "test", "other"] as const;
const CRITICALITIES = ["low", "medium", "high", "critical"] as const;
const ASSET_STATES = ["active", "paused", "disabled"] as const;
const OBSERVATION_TYPES = ["configuration_snapshot", "security_signal", "health_check"] as const;
const MAX_INGEST_BYTES = 24 * 1024;
const MAX_CONFIGURATION_BYTES = 12 * 1024;
const MAX_EVIDENCE_BYTES = 8 * 1024;
const MAX_FINDINGS_BYTES = 32 * 1024;
const MAX_OBSERVATION_AGE_SECONDS = 30 * 86400;
const MAX_FUTURE_SKEW_SECONDS = 300;
const INGEST_RATE_LIMIT = 120;
const SCHEDULED_MONITORING_INTERVAL_SECONDS = 900;
const STALE_ASSET_SECONDS = 24 * 3600;
// Incidents keyed with these reserved (non-finding) keys are meta-incidents and
// are never auto-resolved from absence of evidence alone.
const AUTO_RESOLVE_RESERVED_KEYS = new Set<string>(["risk-regression"]);

export interface MonitoringAssetRow {
	id: string;
	organization_id: string;
	name: string;
	asset_type: string;
	description: string;
	environment: string;
	criticality: string;
	state: string;
	ingest_token_prefix: string;
	ingest_token_hash: string;
	ingest_token_rotated_at: number | null;
	ingest_token_last_used_at: number | null;
	created_by: string | null;
	created_at: number;
	updated_at: number;
	last_seen_at: number | null;
	security_status: string;
	last_risk_severity: string | null;
	last_risk_score: number | null;
	last_outcome: string | null;
}

export interface MonitoringObservationRow {
	id: string;
	organization_id: string;
	asset_id: string;
	idempotency_key: string;
	observed_at: number;
	received_at: number;
	source: string;
	observation_type: string;
	summary: string;
	redacted_evidence_json: string;
	outcome: string;
	severity: string;
	risk_score: number;
	previous_severity: string | null;
	previous_risk_score: number | null;
	risk_changed: number;
	findings_json: string;
	finding_count: number;
}

export interface MonitoringIncidentRow {
	id: string;
	organization_id: string;
	asset_id: string;
	dedupe_key: string;
	title: string;
	description: string;
	severity: string;
	status: string;
	first_seen_at: number;
	last_seen_at: number;
	observation_count: number;
	last_observation_id: string | null;
	acknowledged_at: number | null;
	acknowledged_by: string | null;
	resolved_at: number | null;
	resolved_by: string | null;
	created_at: number;
	updated_at: number;
	asset_name?: string;
}

const ASSET_COLUMNS = "id, organization_id, name, asset_type, description, environment, criticality, state, ingest_token_prefix, ingest_token_hash, ingest_token_rotated_at, ingest_token_last_used_at, created_by, created_at, updated_at, last_seen_at, security_status, last_risk_severity, last_risk_score, last_outcome";
const OBSERVATION_COLUMNS = "id, organization_id, asset_id, idempotency_key, observed_at, received_at, source, observation_type, summary, redacted_evidence_json, outcome, severity, risk_score, previous_severity, previous_risk_score, risk_changed, findings_json, finding_count";
const INCIDENT_COLUMNS = "i.id, i.organization_id, i.asset_id, i.dedupe_key, i.title, i.description, i.severity, i.status, i.first_seen_at, i.last_seen_at, i.observation_count, i.last_observation_id, i.acknowledged_at, i.acknowledged_by, i.resolved_at, i.resolved_by, i.created_at, i.updated_at, a.name AS asset_name";

function publicAsset(row: MonitoringAssetRow) {
	return {
		id: row.id,
		organization_id: row.organization_id,
		name: row.name,
		asset_type: row.asset_type,
		description: row.description,
		environment: row.environment,
		criticality: row.criticality,
		state: row.state,
		ingest_token_prefix: row.ingest_token_prefix,
		ingest_token_rotated_at: row.ingest_token_rotated_at,
		ingest_token_last_used_at: row.ingest_token_last_used_at,
		created_by: row.created_by,
		created_at: row.created_at,
		updated_at: row.updated_at,
		last_seen_at: row.last_seen_at,
		security_status: row.security_status,
		last_risk_severity: row.last_risk_severity,
		last_risk_score: row.last_risk_score,
		last_outcome: row.last_outcome
	};
}

function parseFindings(jsonText: string): unknown[] {
	try {
		const parsed: unknown = JSON.parse(jsonText);
		return Array.isArray(parsed) ? parsed : [];
	} catch {
		return [];
	}
}

function publicObservation(row: MonitoringObservationRow, includeFindings = false) {
	return {
		id: row.id,
		asset_id: row.asset_id,
		observed_at: row.observed_at,
		received_at: row.received_at,
		source: row.source,
		observation_type: row.observation_type,
		summary: row.summary,
		outcome: row.outcome,
		severity: row.severity,
		risk_score: row.risk_score,
		previous_severity: row.previous_severity,
		previous_risk_score: row.previous_risk_score,
		risk_changed: row.risk_changed === 1,
		finding_count: row.finding_count,
		...(includeFindings ? { findings: parseFindings(row.findings_json), evidence: JSON.parse(row.redacted_evidence_json || "{}") } : {})
	};
}

function publicIncident(row: MonitoringIncidentRow) {
	return {
		id: row.id,
		organization_id: row.organization_id,
		asset_id: row.asset_id,
		asset_name: row.asset_name,
		dedupe_key: row.dedupe_key,
		title: row.title,
		description: row.description,
		severity: row.severity,
		status: row.status,
		first_seen_at: row.first_seen_at,
		last_seen_at: row.last_seen_at,
		observation_count: row.observation_count,
		acknowledged_at: row.acknowledged_at,
		acknowledged_by: row.acknowledged_by,
		resolved_at: row.resolved_at,
		resolved_by: row.resolved_by,
		created_at: row.created_at,
		updated_at: row.updated_at
	};
}

async function createIngestToken(): Promise<{ token: string; prefix: string; hash: string }> {
	const prefix = randomToken(6).slice(0, 8);
	const token = `agm_${prefix}_${randomToken(32)}`;
	return { token, prefix, hash: await sha256(token) };
}

export async function authenticateMonitoringIngest(request: Request, env: Env): Promise<MonitoringAssetRow | null> {
	const header = request.headers.get("authorization");
	if (!header || !header.startsWith("Bearer ")) return null;
	const token = header.slice(7).trim();
	if (!/^agm_[A-Za-z0-9_-]{1,20}_[A-Za-z0-9_-]{20,120}$/.test(token)) return null;
	const row = await env.DB.prepare(
		`SELECT ${ASSET_COLUMNS} FROM monitoring_assets WHERE ingest_token_hash = ? AND state = 'active'`
	).bind(await sha256(token)).first<MonitoringAssetRow>();
	if (!row) return null;
	await env.DB.prepare("UPDATE monitoring_assets SET ingest_token_last_used_at = ? WHERE id = ? AND organization_id = ?")
		.bind(nowSeconds(), row.id, row.organization_id).run();
	return row;
}

export interface ScheduledMonitoringResult {
	ran: boolean;
	bucketStart: number;
	assetsChecked: number;
	assetsMarkedUnknown: number;
	failedOrganizations: number;
	completedAt: number;
}

export async function runScheduledMonitoring(env: Env, now = nowSeconds()): Promise<ScheduledMonitoringResult> {
	const bucketStart = now - (now % SCHEDULED_MONITORING_INTERVAL_SECONDS);
	const result: ScheduledMonitoringResult = {
		ran: false,
		bucketStart,
		assetsChecked: 0,
		assetsMarkedUnknown: 0,
		failedOrganizations: 0,
		completedAt: now
	};
	const claimKey = await sha256(`monitoring-scheduled\n${bucketStart}`);
	const claim = await env.DB.prepare(
		"INSERT INTO rate_limits (key_hash, window_start, count, expires_at) VALUES (?, ?, 1, ?) " +
		"ON CONFLICT(key_hash, window_start) DO NOTHING RETURNING count"
	).bind(claimKey, bucketStart, bucketStart + SCHEDULED_MONITORING_INTERVAL_SECONDS * 2).first<{ count: number }>();
	if (!claim) return result;
	result.ran = true;
	const releaseClaim = async () => {
		await env.DB.prepare("DELETE FROM rate_limits WHERE key_hash = ? AND window_start = ?").bind(claimKey, bucketStart).run();
	};
	try {
		const cutoff = now - STALE_ASSET_SECONDS;
		let lastOrganizationId = "";
		while (true) {
			const page = await env.DB.prepare(
				"SELECT id FROM organizations WHERE id > ? ORDER BY id LIMIT 100"
			).bind(lastOrganizationId).all<{ id: string }>();
			if (page.results.length === 0) break;
			for (const organization of page.results) {
				lastOrganizationId = organization.id;
				try {
					const checked = await env.DB.prepare(
						"SELECT COUNT(*) AS count FROM monitoring_assets WHERE organization_id = ? AND state = 'active'"
					).bind(organization.id).first<{ count: number }>();
					const assetsChecked = Number(checked?.count ?? 0);
					result.assetsChecked += assetsChecked;
					const updated = await env.DB.prepare(
						"UPDATE monitoring_assets SET security_status = 'unknown', last_outcome = NULL, updated_at = ? " +
						"WHERE organization_id = ? AND state = 'active' AND security_status != 'unknown' " +
						"AND (last_seen_at IS NULL OR last_seen_at < ?)"
					).bind(now, organization.id, cutoff).run();
					const markedUnknown = updated.meta.changes ?? 0;
					result.assetsMarkedUnknown += markedUnknown;
					await recordAuditEvent(env, organization.id, null, "monitoring.scheduled_check_completed", {
						bucket_start: bucketStart,
						assets_checked: assetsChecked,
						assets_marked_unknown: markedUnknown,
						stale_after_seconds: STALE_ASSET_SECONDS
					}, {
						createdAt: now,
						queueOutbox: false,
						eventId: `monitoring-scheduled:${organization.id}:${bucketStart}:completed`,
						idempotent: true
					});
				} catch (error) {
					result.failedOrganizations += 1;
					console.error(JSON.stringify({
						event: "monitoring_scheduled_check_failed",
						bucketStart,
						errorName: error instanceof Error ? error.name : "UnknownError"
					}));
					try {
						await recordAuditEvent(env, organization.id, null, "monitoring.scheduled_check_failed", {
							bucket_start: bucketStart,
							error_name: error instanceof Error ? error.name : "UnknownError"
						}, {
							createdAt: now,
							queueOutbox: false,
							eventId: `monitoring-scheduled:${organization.id}:${bucketStart}:failed`,
							idempotent: true
						});
					} catch {
						// The database may be unavailable; the structured log above is the fallback.
					}
				}
			}
		}
		if (result.failedOrganizations > 0) {
			// Release the bucket claim so the next scheduled run can retry safely.
			await releaseClaim();
		}
		return result;
	} catch (error) {
		try {
			await releaseClaim();
		} catch {
			// Claim release is best effort; the row expires with the rate-limit window.
		}
		throw error;
	}
}

export async function ingestRateLimited(env: Env, request: Request, assetId: string): Promise<boolean> {
	const ip = request.headers.get("cf-connecting-ip") ?? "unknown";
	const key = await sha256(`monitoring-ingest\n${ip}\n${assetId}`);
	const now = nowSeconds();
	const windowStart = now - (now % 900);
	const row = await env.DB.prepare(
		"INSERT INTO rate_limits (key_hash, window_start, count, expires_at) VALUES (?, ?, 1, ?) " +
		"ON CONFLICT(key_hash, window_start) DO UPDATE SET count = rate_limits.count + 1, expires_at = excluded.expires_at RETURNING count"
	).bind(key, windowStart, windowStart + 1800).first<{ count: number }>();
	return (row?.count ?? 0) > INGEST_RATE_LIMIT;
}

async function loadAsset(env: Env, orgId: string, assetId: string): Promise<MonitoringAssetRow | null> {
	if (!assetId || assetId.length > 100) return null;
	return env.DB.prepare(
		`SELECT ${ASSET_COLUMNS} FROM monitoring_assets WHERE id = ? AND organization_id = ?`
	).bind(assetId, orgId).first<MonitoringAssetRow>();
}

function validAssetField(value: unknown, allowed: readonly string[]): string | null {
	return typeof value === "string" && allowed.includes(value) ? value : null;
}

function parseAssetFields(input: JsonRecord, current?: MonitoringAssetRow): { ok: true; fields: { name: string; assetType: string; description: string; environment: string; criticality: string; state: string } } | { ok: false; error: string } {
	const name = input.name === undefined ? current?.name ?? "" : asString(input.name, 100) ?? "";
	if (!name) return { ok: false, error: "A monitoring asset name of 1 to 100 characters is required" };
	const assetType = input.assetType === undefined
		? current?.asset_type ?? "ai_agent"
		: validAssetField(input.assetType, ASSET_TYPES);
	if (!assetType) return { ok: false, error: "assetType is invalid" };
	const description = input.description === undefined
		? current?.description ?? ""
		: typeof input.description === "string" && input.description.length <= 500
			? input.description.trim()
			: null;
	if (description === null) return { ok: false, error: "description must be 500 characters or fewer" };
	const environment = input.environment === undefined
		? current?.environment ?? "production"
		: validAssetField(input.environment, ENVIRONMENTS);
	if (!environment) return { ok: false, error: "environment is invalid" };
	const criticality = input.criticality === undefined
		? current?.criticality ?? "medium"
		: validAssetField(input.criticality, CRITICALITIES);
	if (!criticality) return { ok: false, error: "criticality is invalid" };
	const state = input.state === undefined
		? current?.state ?? "active"
		: validAssetField(input.state, ASSET_STATES);
	if (!state) return { ok: false, error: "state is invalid" };
	return { ok: true, fields: { name, assetType, description, environment, criticality, state } };
}

export async function listMonitoringAssets(env: Env, orgId: string): Promise<Response> {
	const rows = await env.DB.prepare(
		`SELECT ${ASSET_COLUMNS} FROM monitoring_assets WHERE organization_id = ? ORDER BY created_at DESC LIMIT 200`
	).bind(orgId).all<MonitoringAssetRow>();
	return json({ assets: rows.results.map(publicAsset) });
}

export async function createMonitoringAsset(request: Request, env: Env, orgId: string, session: SessionContext): Promise<Response> {
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	const parsed = parseAssetFields(input);
	if (!parsed.ok) return fail(parsed.error, 400);
	const blocked = await entitlementError(env, orgId, "assets");
	if (blocked) return blocked;
	const material = await createIngestToken();
	const now = nowSeconds();
	const id = crypto.randomUUID();
	try {
		await env.DB.prepare(
			"INSERT INTO monitoring_assets (id, organization_id, name, asset_type, description, environment, criticality, state, ingest_token_prefix, ingest_token_hash, created_by, created_at, updated_at) " +
			"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
		).bind(
			id, orgId, parsed.fields.name, parsed.fields.assetType, parsed.fields.description, parsed.fields.environment,
			parsed.fields.criticality, parsed.fields.state, material.prefix, material.hash, session.user.id, now, now
		).run();
	} catch (error) {
		const message = error instanceof Error ? error.message : "";
		if (message.includes("entitlement_limit_exceeded") || message.includes("contract_not_active")) return fail("Enterprise plan asset limit reached or contract is not active", 402);
		throw error;
	}
	await recordAuditEvent(env, orgId, session.user.id, "monitoring.asset_created", {
		asset_id: id,
		asset_type: parsed.fields.assetType,
		environment: parsed.fields.environment,
		criticality: parsed.fields.criticality
	});
	const asset = await loadAsset(env, orgId, id);
	return json({
		asset: asset ? publicAsset(asset) : null,
		ingestToken: material.token,
		ingestEndpoint: "/api/monitoring/ingest",
		tokenShownOnce: true
	}, 201);
}

export async function getMonitoringAsset(env: Env, orgId: string, assetId: string): Promise<Response> {
	const asset = await loadAsset(env, orgId, assetId);
	if (!asset) return fail("Monitoring asset not found", 404);
	const observations = await env.DB.prepare(
		`SELECT ${OBSERVATION_COLUMNS} FROM monitoring_observations WHERE organization_id = ? AND asset_id = ? ORDER BY received_at DESC, rowid DESC LIMIT 50`
	).bind(orgId, assetId).all<MonitoringObservationRow>();
	const incidents = await env.DB.prepare(
		`SELECT ${INCIDENT_COLUMNS} FROM monitoring_incidents i JOIN monitoring_assets a ON a.id = i.asset_id AND a.organization_id = i.organization_id ` +
		"WHERE i.organization_id = ? AND i.asset_id = ? ORDER BY i.last_seen_at DESC LIMIT 50"
	).bind(orgId, assetId).all<MonitoringIncidentRow>();
	return json({
		asset: publicAsset(asset),
		observations: observations.results.map(row => publicObservation(row, true)),
		incidents: incidents.results.map(publicIncident)
	});
}

export async function updateMonitoringAsset(request: Request, env: Env, orgId: string, assetId: string, session: SessionContext): Promise<Response> {
	const current = await loadAsset(env, orgId, assetId);
	if (!current) return fail("Monitoring asset not found", 404);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	const parsed = parseAssetFields(input, current);
	if (!parsed.ok) return fail(parsed.error, 400);
	const now = nowSeconds();
	await env.DB.prepare(
		"UPDATE monitoring_assets SET name = ?, asset_type = ?, description = ?, environment = ?, criticality = ?, state = ?, updated_at = ? WHERE id = ? AND organization_id = ?"
	).bind(
		parsed.fields.name, parsed.fields.assetType, parsed.fields.description, parsed.fields.environment,
		parsed.fields.criticality, parsed.fields.state, now, assetId, orgId
	).run();
	await recordAuditEvent(env, orgId, session.user.id, "monitoring.asset_updated", { asset_id: assetId, state: parsed.fields.state });
	const updated = await loadAsset(env, orgId, assetId);
	return json({ asset: updated ? publicAsset(updated) : null });
}

export async function rotateMonitoringAssetToken(request: Request, env: Env, orgId: string, assetId: string, session: SessionContext): Promise<Response> {
	const current = await loadAsset(env, orgId, assetId);
	if (!current) return fail("Monitoring asset not found", 404);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	const material = await createIngestToken();
	const now = nowSeconds();
	await env.DB.prepare(
		"UPDATE monitoring_assets SET ingest_token_prefix = ?, ingest_token_hash = ?, ingest_token_rotated_at = ?, ingest_token_last_used_at = NULL, updated_at = ? WHERE id = ? AND organization_id = ?"
	).bind(material.prefix, material.hash, now, now, assetId, orgId).run();
	await recordAuditEvent(env, orgId, session.user.id, "monitoring.token_rotated", { asset_id: assetId });
	return json({ ok: true, ingestToken: material.token, ingestEndpoint: "/api/monitoring/ingest", tokenShownOnce: true });
}

export async function deleteMonitoringAsset(request: Request, env: Env, orgId: string, assetId: string, session: SessionContext): Promise<Response> {
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	if (input.confirm !== true) return fail("Confirmation is required", 400);
	const result = await env.DB.prepare("DELETE FROM monitoring_assets WHERE id = ? AND organization_id = ?").bind(assetId, orgId).run();
	if ((result.meta.changes ?? 0) !== 1) return fail("Monitoring asset not found", 404);
	await recordAuditEvent(env, orgId, session.user.id, "monitoring.asset_deleted", { asset_id: assetId });
	return json({ ok: true });
}

export async function updateMonitoringConfig(request: Request, env: Env, orgId: string, session: SessionContext): Promise<Response> {
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	const days = input.monitoringRetentionDays;
	if (typeof days !== "number" || !Number.isInteger(days) || days < 1 || days > 3650) {
		return fail("monitoringRetentionDays must be an integer from 1 to 3650", 400);
	}
	const result = await env.DB.prepare("UPDATE organizations SET monitoring_retention_days = ? WHERE id = ?").bind(days, orgId).run();
	if ((result.meta.changes ?? 0) !== 1) return fail("Organization not found", 404);
	await recordAuditEvent(env, orgId, session.user.id, "monitoring.config_updated", { monitoring_retention_days: days });
	return json({ ok: true, retentionDays: days });
}

export async function listMonitoringObservations(request: Request, env: Env, orgId: string): Promise<Response> {
	const url = new URL(request.url);
	const assetId = url.searchParams.get("assetId");
	if (assetId && assetId.length > 100) return fail("Invalid asset filter", 400);
	const limitRaw = Number(url.searchParams.get("limit") ?? "50");
	const limit = Number.isInteger(limitRaw) && limitRaw >= 1 && limitRaw <= 100 ? limitRaw : 50;
	const rows = assetId
		? await env.DB.prepare(
			`SELECT ${OBSERVATION_COLUMNS} FROM monitoring_observations WHERE organization_id = ? AND asset_id = ? ORDER BY received_at DESC, rowid DESC LIMIT ?`
		).bind(orgId, assetId, limit).all<MonitoringObservationRow>()
		: await env.DB.prepare(
			`SELECT ${OBSERVATION_COLUMNS} FROM monitoring_observations WHERE organization_id = ? ORDER BY received_at DESC, rowid DESC LIMIT ?`
		).bind(orgId, limit).all<MonitoringObservationRow>();
	return json({ observations: rows.results.map(row => publicObservation(row)) });
}

export async function listMonitoringIncidents(request: Request, env: Env, orgId: string): Promise<Response> {
	const url = new URL(request.url);
	const status = url.searchParams.get("status");
	if (status && !["open", "acknowledged", "resolved"].includes(status)) return fail("Invalid incident status filter", 400);
	const assetId = url.searchParams.get("assetId");
	if (assetId && assetId.length > 100) return fail("Invalid asset filter", 400);
	const where = ["i.organization_id = ?"];
	const bindings: unknown[] = [orgId];
	if (status) {
		where.push("i.status = ?");
		bindings.push(status);
	}
	if (assetId) {
		where.push("i.asset_id = ?");
		bindings.push(assetId);
	}
	const rows = await env.DB.prepare(
		`SELECT ${INCIDENT_COLUMNS} FROM monitoring_incidents i JOIN monitoring_assets a ON a.id = i.asset_id AND a.organization_id = i.organization_id ` +
		`WHERE ${where.join(" AND ")} ORDER BY i.last_seen_at DESC LIMIT 100`
	).bind(...bindings).all<MonitoringIncidentRow>();
	return json({ incidents: rows.results.map(publicIncident) });
}

export async function getMonitoringIncident(env: Env, orgId: string, incidentId: string): Promise<Response> {
	if (!incidentId || incidentId.length > 100) return fail("Monitoring incident not found", 404);
	const row = await env.DB.prepare(
		`SELECT ${INCIDENT_COLUMNS} FROM monitoring_incidents i JOIN monitoring_assets a ON a.id = i.asset_id AND a.organization_id = i.organization_id ` +
		"WHERE i.id = ? AND i.organization_id = ?"
	).bind(incidentId, orgId).first<MonitoringIncidentRow>();
	if (!row) return fail("Monitoring incident not found", 404);
	const history = await env.DB.prepare(
		"SELECT id, actor_user_id, action, note, created_at FROM monitoring_incident_history WHERE organization_id = ? AND incident_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 100"
	).bind(orgId, incidentId).all();
	return json({ incident: publicIncident(row), history: history.results });
}

async function incidentForOrg(env: Env, orgId: string, incidentId: string): Promise<MonitoringIncidentRow | null> {
	if (!incidentId || incidentId.length > 100) return null;
	return env.DB.prepare(
		`SELECT ${INCIDENT_COLUMNS} FROM monitoring_incidents i JOIN monitoring_assets a ON a.id = i.asset_id AND a.organization_id = i.organization_id ` +
		"WHERE i.id = ? AND i.organization_id = ?"
	).bind(incidentId, orgId).first<MonitoringIncidentRow>();
}

export async function acknowledgeMonitoringIncident(request: Request, env: Env, orgId: string, incidentId: string, session: SessionContext): Promise<Response> {
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	const note = input.note === undefined ? "" : asString(input.note, 500) ?? "";
	const incident = await incidentForOrg(env, orgId, incidentId);
	if (!incident) return fail("Monitoring incident not found", 404);
	if (incident.status === "resolved") return fail("Resolved incidents cannot be acknowledged", 409);
	if (incident.status === "acknowledged") return json({ ok: true, incident: publicIncident(incident), alreadyAcknowledged: true });
	const now = nowSeconds();
	await env.DB.batch([
		env.DB.prepare(
			"UPDATE monitoring_incidents SET status = 'acknowledged', acknowledged_at = ?, acknowledged_by = ?, updated_at = ? WHERE id = ? AND organization_id = ? AND status = 'open'"
		).bind(now, session.user.id, now, incidentId, orgId),
		env.DB.prepare(
			"INSERT INTO monitoring_incident_history (id, organization_id, incident_id, actor_user_id, action, note, created_at) VALUES (?, ?, ?, ?, 'acknowledged', ?, ?)"
		).bind(crypto.randomUUID(), orgId, incidentId, session.user.id, note, now)
	]);
	await recordAuditEvent(env, orgId, session.user.id, "monitoring.incident_acknowledged", { incident_id: incidentId, asset_id: incident.asset_id, severity: incident.severity });
	const updated = await incidentForOrg(env, orgId, incidentId);
	return json({ ok: true, incident: updated ? publicIncident(updated) : null });
}

export async function resolveMonitoringIncident(request: Request, env: Env, orgId: string, incidentId: string, session: SessionContext): Promise<Response> {
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	if (input.confirm !== true) return fail("Confirmation is required", 400);
	const note = input.note === undefined ? "" : asString(input.note, 500) ?? "";
	const incident = await incidentForOrg(env, orgId, incidentId);
	if (!incident) return fail("Monitoring incident not found", 404);
	if (incident.status === "resolved") return fail("Monitoring incident is already resolved", 409);
	const now = nowSeconds();
	await env.DB.batch([
		env.DB.prepare(
			"UPDATE monitoring_incidents SET status = 'resolved', resolved_at = ?, resolved_by = ?, updated_at = ? WHERE id = ? AND organization_id = ? AND status IN ('open', 'acknowledged')"
		).bind(now, session.user.id, now, incidentId, orgId),
		env.DB.prepare(
			"INSERT INTO monitoring_incident_history (id, organization_id, incident_id, actor_user_id, action, note, created_at) VALUES (?, ?, ?, ?, 'resolved', ?, ?)"
		).bind(crypto.randomUUID(), orgId, incidentId, session.user.id, note, now)
	]);
	await recordAuditEvent(env, orgId, session.user.id, "monitoring.incident_resolved", { incident_id: incidentId, asset_id: incident.asset_id, severity: incident.severity });
	const updated = await incidentForOrg(env, orgId, incidentId);
	return json({ ok: true, incident: updated ? publicIncident(updated) : null });
}

export async function monitoringStatus(env: Env, orgId: string): Promise<Response> {
	const organization = await env.DB.prepare(
		"SELECT monitoring_retention_days FROM organizations WHERE id = ?"
	).bind(orgId).first<{ monitoring_retention_days: number }>();
	if (!organization) return fail("Organization not found", 404);
	const assets = await env.DB.prepare(
		`SELECT ${ASSET_COLUMNS} FROM monitoring_assets WHERE organization_id = ? ORDER BY last_seen_at DESC, created_at DESC LIMIT 200`
	).bind(orgId).all<MonitoringAssetRow>();
	const activeIncidents = await env.DB.prepare(
		`SELECT ${INCIDENT_COLUMNS} FROM monitoring_incidents i JOIN monitoring_assets a ON a.id = i.asset_id AND a.organization_id = i.organization_id ` +
		"WHERE i.organization_id = ? AND i.status IN ('open', 'acknowledged') ORDER BY CASE i.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, i.last_seen_at DESC LIMIT 100"
	).bind(orgId).all<MonitoringIncidentRow>();
	const recent = await env.DB.prepare(
		`SELECT ${OBSERVATION_COLUMNS} FROM monitoring_observations WHERE organization_id = ? ORDER BY received_at DESC, rowid DESC LIMIT 20`
	).bind(orgId).all<MonitoringObservationRow>();
	const assetList = assets.results;
	const counts = {
		assets: assetList.length,
		activeIncidents: activeIncidents.results.length,
		openIncidents: activeIncidents.results.filter(row => row.status === "open").length,
		acknowledgedIncidents: activeIncidents.results.filter(row => row.status === "acknowledged").length,
		criticalAssets: assetList.filter(row => row.security_status === "critical").length,
		warningAssets: assetList.filter(row => row.security_status === "warning").length,
		healthyAssets: assetList.filter(row => row.security_status === "healthy").length,
		unknownAssets: assetList.filter(row => row.security_status === "unknown").length
	};
	return json({
		retentionDays: organization.monitoring_retention_days,
		counts,
		assets: assetList.map(publicAsset),
		activeIncidents: activeIncidents.results.map(publicIncident),
		history: recent.results.map(row => publicObservation(row))
	});
}

function securityStatusFor(outcome: string, severity: string): string {
	if (outcome === "no_configuration_risks_detected") return "healthy";
	if (outcome === "configuration_risks_found") return severity === "high" ? "critical" : "warning";
	return "unknown";
}

function riskScoreFor(findings: Array<{ severity: unknown }>): number {
	let score = 0;
	for (const finding of findings) score += finding.severity === "high" ? 35 : 15;
	return Math.min(100, score);
}

function severityRank(severity: string | null | undefined): number {
	return severity === "high" ? 3 : severity === "medium" ? 2 : severity === "low" ? 1 : 0;
}

export async function ingestMonitoringObservation(request: Request, env: Env, context?: ExecutionContext): Promise<Response> {
	const asset = await authenticateMonitoringIngest(request, env);
	if (!asset) return fail("Invalid monitoring ingest credential", 401);
	try {
		if (await ingestRateLimited(env, request, asset.id)) return fail("Too many observations. Try again later.", 429);
	} catch {
		return fail("Service temporarily unavailable", 503);
	}
	const input = await readJsonBody(request, MAX_INGEST_BYTES);
	if (input instanceof Response) return input;
	const headerKey = request.headers.get("idempotency-key");
	const rawKey = headerKey ?? input.idempotencyKey;
	const idempotencyKey = typeof rawKey === "string" ? rawKey.trim() : "";
	if (!/^[A-Za-z0-9_.:-]{8,128}$/.test(idempotencyKey)) {
		return fail("A valid Idempotency-Key header or idempotencyKey field is required", 400);
	}
	const duplicate = await env.DB.prepare(
		`SELECT ${OBSERVATION_COLUMNS} FROM monitoring_observations WHERE asset_id = ? AND organization_id = ? AND idempotency_key = ?`
	).bind(asset.id, asset.organization_id, idempotencyKey).first<MonitoringObservationRow>();
	if (duplicate) {
		return json({ deduplicated: true, observation: publicObservation(duplicate, true), incidents: [] });
	}

	const now = nowSeconds();
	const observedAt = input.observedAt === undefined ? now : input.observedAt;
	if (typeof observedAt !== "number" || !Number.isInteger(observedAt) || observedAt < now - MAX_OBSERVATION_AGE_SECONDS || observedAt > now + MAX_FUTURE_SKEW_SECONDS) {
		return fail("observedAt must be a recent integer Unix timestamp", 400);
	}

	let configuration: JsonRecord | undefined;
	if (input.configuration !== undefined) {
		if (!isRecord(input.configuration)) return fail("configuration must be a JSON object", 400);
		if (new TextEncoder().encode(JSON.stringify(input.configuration)).byteLength > MAX_CONFIGURATION_BYTES) {
			return fail("configuration is too large", 413);
		}
		// Keep the raw configuration only in memory for the static assessment. It is never stored.
		configuration = input.configuration;
	}
	const observationType = input.observationType === undefined
		? configuration ? "configuration_snapshot" : "security_signal"
		: validAssetField(input.observationType, OBSERVATION_TYPES);
	if (!observationType) return fail("observationType is invalid", 400);
	const source = input.source === undefined ? "collector" : asString(input.source, 100);
	if (!source) return fail("source must be 1 to 100 characters", 400);
	const summary = input.summary === undefined
		? `${observationType.replaceAll("_", " ")} received`
		: asString(input.summary, 500);
	if (!summary) return fail("summary must be 1 to 500 characters", 400);
	let evidenceJson = "{}";
	if (input.evidence !== undefined) {
		if (!isRecord(input.evidence)) return fail("evidence must be a JSON object", 400);
		evidenceJson = JSON.stringify(redactSecrets(input.evidence));
		if (new TextEncoder().encode(evidenceJson).byteLength > MAX_EVIDENCE_BYTES) return fail("evidence is too large", 413);
	}

	const assessment = assessAgentConfig(configuration);
	const aiAssessment = configuration
		? await runAiSecurityAssessment(env, {
				config: configuration,
				observations: input.evidence !== undefined ? [input.evidence] : []
			})
		: { ok: false as const, code: "unavailable" as const, error: "No configuration supplied for AI analysis" };
	const aiFindings = aiAssessment.ok ? aiAssessment.findings : [];
	const findings = redactSecrets(assessment.checks
		.filter(check => check.status === "risk")
		.map(check => ({ id: check.id, title: check.title, severity: check.severity, evidence: check.evidence, recommendation: check.recommendation }))) as Array<{ id: string; title: string; severity: "high" | "medium"; evidence: string; recommendation: string }>;
	const findingsJson = JSON.stringify(findings);
	if (new TextEncoder().encode(findingsJson).byteLength > MAX_FINDINGS_BYTES) return fail("Assessment findings are too large", 413);
	const severity: "high" | "medium" | "low" = findings.some(finding => finding.severity === "high")
		? "high"
		: findings.length ? "medium" : "low";
	const riskScore = riskScoreFor(findings);
	const previous = await env.DB.prepare(
		`SELECT ${OBSERVATION_COLUMNS} FROM monitoring_observations WHERE organization_id = ? AND asset_id = ? ORDER BY received_at DESC, rowid DESC LIMIT 1`
	).bind(asset.organization_id, asset.id).first<MonitoringObservationRow>();
	const riskChanged = previous
		? previous.severity !== severity || previous.risk_score !== riskScore || previous.outcome !== assessment.outcome
		: false;
	const riskIncreased = previous !== null && (
		severityRank(severity) > severityRank(previous.severity)
		|| riskScore > previous.risk_score
		|| (previous.outcome !== "configuration_risks_found" && assessment.outcome === "configuration_risks_found")
	);
	const observationId = crypto.randomUUID();
	const contract = await loadContract(env, asset.organization_id);
	const reservation = contract ? await recordUsage(env, asset.organization_id, "monitoring_observations", observationId, now) : { ok: true as const, id: null };
	if (!reservation.ok) return fail(reservation.error, reservation.status);
	try {
		await env.DB.prepare(
			"INSERT INTO monitoring_observations (id, organization_id, asset_id, idempotency_key, observed_at, received_at, source, observation_type, summary, redacted_evidence_json, outcome, severity, risk_score, previous_severity, previous_risk_score, risk_changed, findings_json, finding_count) " +
			"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
		).bind(
			observationId, asset.organization_id, asset.id, idempotencyKey, observedAt, now, source, observationType, summary,
			evidenceJson, assessment.outcome, severity, riskScore, previous?.severity ?? null, previous?.risk_score ?? null,
			riskChanged ? 1 : 0, findingsJson, findings.length
		).run();
	} catch {
		if (reservation.id) await releaseUsage(env, reservation.id);
		const replay = await env.DB.prepare(
			`SELECT ${OBSERVATION_COLUMNS} FROM monitoring_observations WHERE asset_id = ? AND organization_id = ? AND idempotency_key = ?`
		).bind(asset.id, asset.organization_id, idempotencyKey).first<MonitoringObservationRow>();
		if (replay) return json({ deduplicated: true, observation: publicObservation(replay, true), incidents: [] });
		throw new Error("Monitoring observation insert failed");
	}

	const incidentResults: Array<{ id: string; dedupe_key: string; status: string; severity: string; action: "opened" | "updated" }> = [];
	const seenKeys = new Set<string>();
	for (const finding of findings) {
		const dedupeKey = String(finding.id || "monitoring-risk").slice(0, 100);
		if (seenKeys.has(dedupeKey)) continue;
		seenKeys.add(dedupeKey);
		const active = await env.DB.prepare(
			"SELECT id, status, severity FROM monitoring_incidents WHERE organization_id = ? AND asset_id = ? AND dedupe_key = ? AND status IN ('open', 'acknowledged')"
		).bind(asset.organization_id, asset.id, dedupeKey).first<{ id: string; status: string; severity: string }>();
		if (active) {
			await env.DB.batch([
				env.DB.prepare(
					"UPDATE monitoring_incidents SET last_seen_at = ?, observation_count = observation_count + 1, last_observation_id = ?, updated_at = ? WHERE id = ? AND organization_id = ?"
				).bind(observedAt, observationId, now, active.id, asset.organization_id),
				env.DB.prepare(
					"INSERT INTO monitoring_incident_history (id, organization_id, incident_id, actor_user_id, action, note, created_at) VALUES (?, ?, ?, NULL, 'observed', ?, ?)"
				).bind(crypto.randomUUID(), asset.organization_id, active.id, `Observation ${observationId}`, now)
			]);
			incidentResults.push({ id: active.id, dedupe_key: dedupeKey, status: active.status, severity: active.severity, action: "updated" });
			continue;
		}
		const incidentId = crypto.randomUUID();
		const title = `${finding.title}`.slice(0, 200) || "Monitoring risk detected";
		const description = `${finding.recommendation}`.slice(0, 1000) || "Review the submitted observation.";
		try {
			await env.DB.batch([
				env.DB.prepare(
					"INSERT INTO monitoring_incidents (id, organization_id, asset_id, dedupe_key, title, description, severity, status, first_seen_at, last_seen_at, observation_count, last_observation_id, created_at, updated_at) " +
					"VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, 1, ?, ?, ?)"
				).bind(incidentId, asset.organization_id, asset.id, dedupeKey, title, description, finding.severity, observedAt, observedAt, observationId, now, now),
				env.DB.prepare(
					"INSERT INTO monitoring_incident_history (id, organization_id, incident_id, actor_user_id, action, note, created_at) VALUES (?, ?, ?, NULL, 'opened', ?, ?)"
				).bind(crypto.randomUUID(), asset.organization_id, incidentId, `Observation ${observationId}`, now)
			]);
		} catch {
			const raced = await env.DB.prepare(
				"SELECT id, status, severity FROM monitoring_incidents WHERE organization_id = ? AND asset_id = ? AND dedupe_key = ? AND status IN ('open', 'acknowledged')"
			).bind(asset.organization_id, asset.id, dedupeKey).first<{ id: string; status: string; severity: string }>();
			if (!raced) throw new Error("Monitoring incident insert failed");
			incidentResults.push({ id: raced.id, dedupe_key: dedupeKey, status: raced.status, severity: raced.severity, action: "updated" });
			continue;
		}
		await recordAuditEvent(env, asset.organization_id, null, "monitoring.incident_opened", {
			incident_id: incidentId,
			asset_id: asset.id,
			rule_id: dedupeKey,
			severity: finding.severity
		});
		await dispatchSecurityAlert(env, context, "monitoring.incident_opened");
		incidentResults.push({ id: incidentId, dedupe_key: dedupeKey, status: "open", severity: finding.severity, action: "opened" });
	}

	const aiSeenKeys = new Set<string>();
	for (const finding of aiFindings) {
		const dedupeKey = `ai:${String(finding.id || "ai-risk").slice(0, 90)}`;
		if (aiSeenKeys.has(dedupeKey)) continue;
		aiSeenKeys.add(dedupeKey);
		const active = await env.DB.prepare(
			"SELECT id, status, severity FROM monitoring_incidents WHERE organization_id = ? AND asset_id = ? AND dedupe_key = ? AND status IN ('open', 'acknowledged')"
		).bind(asset.organization_id, asset.id, dedupeKey).first<{ id: string; status: string; severity: string }>();
		if (active) {
			await env.DB.batch([
				env.DB.prepare(
					"UPDATE monitoring_incidents SET last_seen_at = ?, observation_count = observation_count + 1, last_observation_id = ?, updated_at = ? WHERE id = ? AND organization_id = ?"
				).bind(observedAt, observationId, now, active.id, asset.organization_id),
				env.DB.prepare(
					"INSERT INTO monitoring_incident_history (id, organization_id, incident_id, actor_user_id, action, note, created_at) VALUES (?, ?, ?, NULL, 'observed', ?, ?)"
				).bind(crypto.randomUUID(), asset.organization_id, active.id, `Observation ${observationId}`, now)
			]);
			incidentResults.push({ id: active.id, dedupe_key: dedupeKey, status: active.status, severity: active.severity, action: "updated" });
			continue;
		}
		const incidentId = crypto.randomUUID();
		const title = `AI: ${finding.title}`.slice(0, 200) || "AI monitoring risk detected";
		const description = `${finding.recommendation}`.slice(0, 1000) || "Review the submitted observation.";
		const findingSeverity = finding.severity === "high" || finding.severity === "medium" ? finding.severity : "low";
		try {
			await env.DB.batch([
				env.DB.prepare(
					"INSERT INTO monitoring_incidents (id, organization_id, asset_id, dedupe_key, title, description, severity, status, first_seen_at, last_seen_at, observation_count, last_observation_id, created_at, updated_at) " +
					"VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, 1, ?, ?, ?)"
				).bind(incidentId, asset.organization_id, asset.id, dedupeKey, title, description, findingSeverity, observedAt, observedAt, observationId, now, now),
				env.DB.prepare(
					"INSERT INTO monitoring_incident_history (id, organization_id, incident_id, actor_user_id, action, note, created_at) VALUES (?, ?, ?, NULL, 'opened', ?, ?)"
				).bind(crypto.randomUUID(), asset.organization_id, incidentId, `Observation ${observationId}`, now)
			]);
		} catch {
			const raced = await env.DB.prepare(
				"SELECT id, status, severity FROM monitoring_incidents WHERE organization_id = ? AND asset_id = ? AND dedupe_key = ? AND status IN ('open', 'acknowledged')"
			).bind(asset.organization_id, asset.id, dedupeKey).first<{ id: string; status: string; severity: string }>();
			if (!raced) throw new Error("Monitoring incident insert failed");
			incidentResults.push({ id: raced.id, dedupe_key: dedupeKey, status: raced.status, severity: raced.severity, action: "updated" });
			continue;
		}
		await recordAuditEvent(env, asset.organization_id, null, "monitoring.incident_opened", {
			incident_id: incidentId,
			asset_id: asset.id,
			rule_id: dedupeKey,
			severity: findingSeverity,
			source: "ai"
		});
		await dispatchSecurityAlert(env, context, "monitoring.incident_opened");
		incidentResults.push({ id: incidentId, dedupe_key: dedupeKey, status: "open", severity: findingSeverity, action: "opened" });
	}

	if (riskIncreased && previous) {
		const dedupeKey = "risk-regression";
		const active = await env.DB.prepare(
			"SELECT id, status, severity FROM monitoring_incidents WHERE organization_id = ? AND asset_id = ? AND dedupe_key = ? AND status IN ('open', 'acknowledged')"
		).bind(asset.organization_id, asset.id, dedupeKey).first<{ id: string; status: string; severity: string }>();
		if (active) {
			await env.DB.batch([
				env.DB.prepare(
					"UPDATE monitoring_incidents SET last_seen_at = ?, observation_count = observation_count + 1, last_observation_id = ?, updated_at = ? WHERE id = ? AND organization_id = ?"
				).bind(observedAt, observationId, now, active.id, asset.organization_id),
				env.DB.prepare(
					"INSERT INTO monitoring_incident_history (id, organization_id, incident_id, actor_user_id, action, note, created_at) VALUES (?, ?, ?, NULL, 'observed', ?, ?)"
				).bind(crypto.randomUUID(), asset.organization_id, active.id, `Observation ${observationId}`, now)
			]);
			incidentResults.push({ id: active.id, dedupe_key: dedupeKey, status: active.status, severity: active.severity, action: "updated" });
		} else {
			const incidentId = crypto.randomUUID();
			const regressionSeverity: "high" | "medium" = severity === "high" ? "high" : "medium";
			const description = `Security risk increased from ${previous.severity} (score ${previous.risk_score}) to ${severity} (score ${riskScore}). Review the configuration change.`.slice(0, 1000);
			let opened = false;
			try {
				await env.DB.batch([
					env.DB.prepare(
						"INSERT INTO monitoring_incidents (id, organization_id, asset_id, dedupe_key, title, description, severity, status, first_seen_at, last_seen_at, observation_count, last_observation_id, created_at, updated_at) " +
						"VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, 1, ?, ?, ?)"
					).bind(incidentId, asset.organization_id, asset.id, dedupeKey, "Security risk increased", description, regressionSeverity, observedAt, observedAt, observationId, now, now),
					env.DB.prepare(
						"INSERT INTO monitoring_incident_history (id, organization_id, incident_id, actor_user_id, action, note, created_at) VALUES (?, ?, ?, NULL, 'opened', ?, ?)"
					).bind(crypto.randomUUID(), asset.organization_id, incidentId, `Observation ${observationId}`, now)
				]);
				opened = true;
			} catch {
				const raced = await env.DB.prepare(
					"SELECT id, status, severity FROM monitoring_incidents WHERE organization_id = ? AND asset_id = ? AND dedupe_key = ? AND status IN ('open', 'acknowledged')"
				).bind(asset.organization_id, asset.id, dedupeKey).first<{ id: string; status: string; severity: string }>();
				if (!raced) throw new Error("Monitoring incident insert failed");
				incidentResults.push({ id: raced.id, dedupe_key: dedupeKey, status: raced.status, severity: raced.severity, action: "updated" });
			}
			if (opened) {
				await recordAuditEvent(env, asset.organization_id, null, "monitoring.incident_opened", {
					incident_id: incidentId,
					asset_id: asset.id,
					rule_id: dedupeKey,
					severity: regressionSeverity
				});
				await dispatchSecurityAlert(env, context, "monitoring.incident_opened");
				incidentResults.push({ id: incidentId, dedupe_key: dedupeKey, status: "open", severity: regressionSeverity, action: "opened" });
			}
		}
	}

	const autoResolvedIncidents: Array<{ id: string; dedupe_key: string; severity: string }> = [];
	// Evidence-based auto-resolution. Only a complete configuration snapshot can
	// prove a previously-open finding has cleared. Health checks, security
	// signals, or observations without a configuration are treated as incomplete
	// and never auto-resolve incidents. AI findings are resolved only when the AI
	// assessment actually produced a result, and the reserved regression
	// meta-incident is never auto-resolved from absence of evidence alone.
	if (configuration !== undefined) {
		const presentRuleKeys = new Set(findings.map(finding => String(finding.id || "monitoring-risk").slice(0, 100)));
		const presentAiKeys = new Set(aiAssessment.ok ? aiFindings.map(finding => `ai:${String(finding.id || "ai-risk").slice(0, 90)}`) : []);
		const activeIncidents = await env.DB.prepare(
			"SELECT id, dedupe_key, severity FROM monitoring_incidents WHERE organization_id = ? AND asset_id = ? AND status IN ('open', 'acknowledged')"
		).bind(asset.organization_id, asset.id).all<{ id: string; dedupe_key: string; severity: string }>();
		for (const incident of activeIncidents.results) {
			if (AUTO_RESOLVE_RESERVED_KEYS.has(incident.dedupe_key)) continue;
			const isAiIncident = incident.dedupe_key.startsWith("ai:");
			const stillPresent = isAiIncident
				? !aiAssessment.ok || presentAiKeys.has(incident.dedupe_key)
				: presentRuleKeys.has(incident.dedupe_key);
			if (stillPresent) continue;
			const resolution = await env.DB.batch([
				env.DB.prepare(
					"UPDATE monitoring_incidents SET status = 'resolved', resolved_at = ?, resolved_by = NULL, updated_at = ? WHERE id = ? AND organization_id = ? AND status IN ('open', 'acknowledged')"
				).bind(now, now, incident.id, asset.organization_id),
				env.DB.prepare(
					"INSERT INTO monitoring_incident_history (id, organization_id, incident_id, actor_user_id, action, note, created_at) VALUES (?, ?, ?, NULL, 'resolved', ?, ?)"
				).bind(crypto.randomUUID(), asset.organization_id, incident.id, `Auto-resolved: finding cleared in observation ${observationId}`, now)
			]);
			if ((resolution[0]?.meta.changes ?? 0) !== 1) continue;
			await recordAuditEvent(env, asset.organization_id, null, "monitoring.incident_auto_resolved", {
				incident_id: incident.id,
				asset_id: asset.id,
				dedupe_key: incident.dedupe_key,
				severity: incident.severity,
				observation_id: observationId
			});
			autoResolvedIncidents.push({ id: incident.id, dedupe_key: incident.dedupe_key, severity: incident.severity });
		}
	}

	const securityStatus = securityStatusFor(assessment.outcome, severity);
	await env.DB.prepare(
		"UPDATE monitoring_assets SET last_seen_at = CASE WHEN last_seen_at IS NULL OR last_seen_at < ? THEN ? ELSE last_seen_at END, " +
		"security_status = ?, last_risk_severity = ?, last_risk_score = ?, last_outcome = ?, updated_at = ? WHERE id = ? AND organization_id = ?"
	).bind(observedAt, observedAt, securityStatus, severity, riskScore, assessment.outcome, now, asset.id, asset.organization_id).run();
	await recordAuditEvent(env, asset.organization_id, null, "monitoring.observation_ingested", {
		observation_id: observationId,
		asset_id: asset.id,
		observation_type: observationType,
		outcome: assessment.outcome,
		severity,
		risk_score: riskScore,
		finding_count: findings.length,
		incident_count: incidentResults.filter(item => item.action === "opened").length
	});

	const saved = await env.DB.prepare(
		`SELECT ${OBSERVATION_COLUMNS} FROM monitoring_observations WHERE id = ? AND organization_id = ?`
	).bind(observationId, asset.organization_id).first<MonitoringObservationRow>();
	return json({
		deduplicated: false,
		observation: saved ? publicObservation(saved, true) : null,
		assessment: { outcome: assessment.outcome, summary: assessment.summary, findings },
		ai: aiAssessment,
		incidents: incidentResults,
		autoResolvedIncidents
	}, 201);
}
