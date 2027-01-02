import type { Env, SessionContext } from "./types";
import { asString, fail, isRecord, json, nowSeconds, readJsonBody, type JsonRecord } from "./http";
import { redactSecrets } from "./siem";
import { validEmail } from "./security";
import { recordAuditEvent } from "./audit";
import { entitlementError } from "./contracts";
import { authenticateMonitoringIngest, ingestRateLimited } from "./monitoring";
import { clampScore, highestSeverity, parseJsonObject, parseLimit, parseStringArray, readStringArrayField, riskSeverityForScore, severityRank, stringifyArray } from "./ai-shared";

/**
 * AI asset discovery and inventory, shadow AI detection, posture assessment and
 * MCP server governance. All records are organization scoped. Discovery accepts
 * reported metadata only and never reaches into customer systems.
 */

export const AI_ASSET_KINDS = ["ai_agent", "ai_assistant", "ai_application", "model_endpoint", "mcp_server", "tool", "copilot", "code_repository", "browser_extension", "cloud_ai_service", "other"] as const;
export const AI_DISCOVERY_SOURCES = ["manual", "endpoint", "browser", "code_repository", "cloud", "network", "integration", "import", "collector"] as const;
export const AI_ENVIRONMENTS = ["production", "staging", "development", "test", "other"] as const;
export const AI_ASSET_STATES = ["active", "retired"] as const;
export const AI_MCP_TRANSPORTS = ["stdio", "sse", "streamable_http", "other"] as const;
export const AI_MCP_APPROVAL_STATUSES = ["pending", "approved", "denied", "revoked"] as const;

export interface AiAssetRow {
	id: string;
	organization_id: string;
	fingerprint: string;
	name: string;
	asset_kind: string;
	vendor: string;
	environment: string;
	discovery_source: string;
	owner_email: string | null;
	owner_name: string | null;
	sanctioned: number;
	is_shadow: number;
	risk_score: number;
	risk_severity: string;
	data_classes_json: string;
	capabilities_json: string;
	metadata_json: string;
	state: string;
	first_seen_at: number;
	last_seen_at: number;
	created_by: string | null;
	created_at: number;
	updated_at: number;
}

export interface AiFindingRow {
	id: string;
	organization_id: string;
	asset_id: string;
	rule_id: string;
	category: string;
	title: string;
	severity: string;
	evidence: string;
	recommendation: string;
	status: string;
	first_seen_at: number;
	last_seen_at: number;
	created_at: number;
	updated_at: number;
}

export interface AiMcpServerRow {
	id: string;
	organization_id: string;
	name: string;
	endpoint: string;
	transport: string;
	approval_status: string;
	auth_required: number;
	tools_json: string;
	approved_tools_json: string;
	data_classes_json: string;
	risk_score: number;
	discovery_source: string;
	approved_by: string | null;
	approved_at: number | null;
	first_seen_at: number;
	last_seen_at: number;
	created_by: string | null;
	created_at: number;
	updated_at: number;
}

const ASSET_COLUMNS = "id, organization_id, fingerprint, name, asset_kind, vendor, environment, discovery_source, owner_email, owner_name, sanctioned, is_shadow, risk_score, risk_severity, data_classes_json, capabilities_json, metadata_json, state, first_seen_at, last_seen_at, created_by, created_at, updated_at";
const FINDING_COLUMNS = "id, organization_id, asset_id, rule_id, category, title, severity, evidence, recommendation, status, first_seen_at, last_seen_at, created_at, updated_at";
const MCP_COLUMNS = "id, organization_id, name, endpoint, transport, approval_status, auth_required, tools_json, approved_tools_json, data_classes_json, risk_score, discovery_source, approved_by, approved_at, first_seen_at, last_seen_at, created_by, created_at, updated_at";

export function publicAiAsset(row: AiAssetRow) {
	return {
		id: row.id,
		fingerprint: row.fingerprint,
		name: row.name,
		assetKind: row.asset_kind,
		vendor: row.vendor,
		environment: row.environment,
		discoverySource: row.discovery_source,
		owner: row.owner_email || row.owner_name ? { email: row.owner_email, name: row.owner_name } : null,
		sanctioned: row.sanctioned === 1,
		isShadow: row.is_shadow === 1,
		riskScore: row.risk_score,
		riskSeverity: row.risk_severity,
		dataClasses: parseStringArray(row.data_classes_json),
		capabilities: parseStringArray(row.capabilities_json),
		metadata: parseJsonObject(row.metadata_json),
		state: row.state,
		firstSeenAt: row.first_seen_at,
		lastSeenAt: row.last_seen_at,
		createdAt: row.created_at,
		updatedAt: row.updated_at
	};
}

export function publicAiFinding(row: AiFindingRow) {
	return {
		id: row.id,
		assetId: row.asset_id,
		ruleId: row.rule_id,
		category: row.category,
		title: row.title,
		severity: row.severity,
		evidence: row.evidence,
		recommendation: row.recommendation,
		status: row.status,
		firstSeenAt: row.first_seen_at,
		lastSeenAt: row.last_seen_at
	};
}

export function publicAiMcpServer(row: AiMcpServerRow) {
	return {
		id: row.id,
		name: row.name,
		endpoint: row.endpoint,
		transport: row.transport,
		approvalStatus: row.approval_status,
		authRequired: row.auth_required === 1,
		tools: parseStringArray(row.tools_json),
		approvedTools: parseStringArray(row.approved_tools_json),
		dataClasses: parseStringArray(row.data_classes_json),
		riskScore: row.risk_score,
		discoverySource: row.discovery_source,
		approvedBy: row.approved_by,
		approvedAt: row.approved_at,
		firstSeenAt: row.first_seen_at,
		lastSeenAt: row.last_seen_at
	};
}

// ---------------------------------------------------------------------------
// Posture assessment
// ---------------------------------------------------------------------------

export interface PostureFinding {
	ruleId: string;
	category: "posture" | "data_exposure" | "tool_risk" | "mcp" | "identity" | "runtime" | "intent";
	title: string;
	severity: "high" | "medium" | "low";
	evidence: string;
	recommendation: string;
}

export interface PostureAssessmentInput {
	assetKind: string;
	environment: string;
	sanctioned: boolean;
	isShadow: boolean;
	ownerEmail: string | null;
	ownerName: string | null;
	dataClasses: readonly string[];
	capabilities: readonly string[];
	mcpApproved?: boolean;
	state: string;
}

const SENSITIVE_DATA_CLASSES = ["credentials", "secrets", "pii", "phi", "pci", "financial", "customer_data", "source_code", "regulated"];
const HIGH_RISK_CAPABILITIES = ["code_execution", "file_write", "filesystem_write", "shell", "external_network", "network_egress", "data_exfiltration", "admin", "privilege_escalation", "payment", "database_write", "email_send"];

const SEVERITY_WEIGHT: Record<string, number> = { high: 35, medium: 20, low: 10 };

/** Deterministic, read-only posture assessment for a discovered AI asset. */
export function assessAiAssetPosture(input: PostureAssessmentInput): { findings: PostureFinding[]; riskScore: number; riskSeverity: string } {
	const findings: PostureFinding[] = [];
	const push = (finding: PostureFinding) => findings.push(finding);

	if (input.isShadow || !input.sanctioned) {
		push({
			ruleId: "AI-SHADOW-001",
			category: "posture",
			title: "Unsanctioned (shadow) AI asset",
			severity: input.environment === "production" ? "high" : "medium",
			evidence: `asset is not sanctioned (discovery environment: ${input.environment})`,
			recommendation: "Review the asset owner, confirm business need, and sanction or block it through change management."
		});
	}
	if (!input.ownerEmail && !input.ownerName) {
		push({
			ruleId: "AI-OWNER-001",
			category: "identity",
			title: "AI asset has no accountable owner",
			severity: "medium",
			evidence: "no owner email or name recorded",
			recommendation: "Assign an accountable owner so incidents and reviews have a responsible party."
		});
	}
	const sensitive = input.dataClasses.filter(value => SENSITIVE_DATA_CLASSES.includes(value.toLowerCase()));
	if (sensitive.length) {
		push({
			ruleId: "AI-DATA-001",
			category: "data_exposure",
			title: "AI asset handles sensitive or regulated data",
			severity: sensitive.some(value => ["credentials", "secrets", "pci", "phi"].includes(value.toLowerCase())) ? "high" : "medium",
			evidence: `data classes: ${sensitive.join(", ")}`,
			recommendation: "Confirm data protection controls, redaction, and least-privilege access for these data classes."
		});
	}
	const risky = input.capabilities.filter(value => HIGH_RISK_CAPABILITIES.includes(value.toLowerCase()));
	if (risky.length) {
		push({
			ruleId: "AI-CAP-001",
			category: "tool_risk",
			title: "AI asset declares high-risk capabilities",
			severity: "high",
			evidence: `capabilities: ${risky.join(", ")}`,
			recommendation: "Require human approval for high-risk actions and restrict the tool or scope the asset may invoke."
		});
	}
	if (input.assetKind === "mcp_server" && input.mcpApproved === false) {
		push({
			ruleId: "AI-MCP-001",
			category: "mcp",
			title: "MCP server is not approved",
			severity: "high",
			evidence: "MCP server approval status is pending, denied, or revoked",
			recommendation: "Review the MCP server, its declared tools, and approve or revoke access explicitly."
		});
	}

	let riskScore = 0;
	for (const finding of findings) riskScore += SEVERITY_WEIGHT[finding.severity] ?? 10;
	if (input.isShadow) riskScore += 15;
	riskScore = clampScore(riskScore);
	return { findings, riskScore, riskSeverity: riskSeverityForScore(riskScore) };
}

/**
 * Runs a deterministic posture assessment, upserts findings (one active row per
 * rule), resolves rules that no longer apply, and refreshes the asset risk.
 */
export async function runAiAssetAssessment(
	env: Env,
	orgId: string,
	asset: AiAssetRow,
	options: { actorId?: string | null; mcpApproved?: boolean; now?: number } = {}
): Promise<{ riskScore: number; riskSeverity: string; openFindings: number }> {
	const now = options.now ?? nowSeconds();
	const assessment = assessAiAssetPosture({
		assetKind: asset.asset_kind,
		environment: asset.environment,
		sanctioned: asset.sanctioned === 1,
		isShadow: asset.is_shadow === 1,
		ownerEmail: asset.owner_email,
		ownerName: asset.owner_name,
		dataClasses: parseStringArray(asset.data_classes_json),
		capabilities: parseStringArray(asset.capabilities_json),
		mcpApproved: options.mcpApproved,
		state: asset.state
	});
	const activeRuleIds = new Set(assessment.findings.map(finding => finding.ruleId));
	const existing = await env.DB.prepare(
		`SELECT ${FINDING_COLUMNS} FROM ai_security_findings WHERE organization_id = ? AND asset_id = ?`
	).bind(orgId, asset.id).all<AiFindingRow>();
	const statements = [];
	for (const finding of assessment.findings) {
		statements.push(
			env.DB.prepare(
				"INSERT INTO ai_security_findings (id, organization_id, asset_id, rule_id, category, title, severity, evidence, recommendation, status, first_seen_at, last_seen_at, created_at, updated_at) " +
				"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?) " +
				"ON CONFLICT(asset_id, rule_id) DO UPDATE SET category = excluded.category, title = excluded.title, severity = excluded.severity, evidence = excluded.evidence, recommendation = excluded.recommendation, status = 'open', last_seen_at = excluded.last_seen_at, updated_at = excluded.updated_at"
			).bind(crypto.randomUUID(), orgId, asset.id, finding.ruleId, finding.category, finding.title.slice(0, 200), finding.severity, finding.evidence.slice(0, 1000), finding.recommendation.slice(0, 1000), now, now, now, now)
		);
	}
	for (const row of existing.results) {
		if (activeRuleIds.has(row.rule_id)) continue;
		if (row.status !== "open") continue;
		statements.push(
			env.DB.prepare("UPDATE ai_security_findings SET status = 'resolved', updated_at = ? WHERE id = ? AND organization_id = ?").bind(now, row.id, orgId)
		);
	}
	statements.push(
		env.DB.prepare("UPDATE ai_assets SET risk_score = ?, risk_severity = ?, updated_at = ? WHERE id = ? AND organization_id = ?")
			.bind(assessment.riskScore, assessment.riskSeverity, now, asset.id, orgId)
	);
	if (statements.length) await env.DB.batch(statements);
	return { riskScore: assessment.riskScore, riskSeverity: assessment.riskSeverity, openFindings: assessment.findings.length };
}

// ---------------------------------------------------------------------------
// Asset CRUD
// ---------------------------------------------------------------------------

function assetKindForMonitoringType(type: string): string {
	const map: Record<string, string> = {
		ai_agent: "ai_agent",
		model_endpoint: "model_endpoint",
		mcp_server: "mcp_server",
		tool: "tool",
		application: "ai_application",
		other: "other"
	};
	return map[type] ?? "other";
}

function redactAiText(value: string): string {
	const redacted = redactSecrets(value);
	return typeof redacted === "string" ? redacted : "[REDACTED]";
}

function redactAiStrings(values: string[]): string[] {
	return values.map(redactAiText);
}

function sanitizeMetadata(input: unknown): string | null {
	if (input === undefined) return "{}";
	if (typeof input !== "object" || input === null || Array.isArray(input)) return null;
	const jsonText = JSON.stringify(redactSecrets(input as JsonRecord));
	if (new TextEncoder().encode(jsonText).byteLength > 16384) return null;
	return jsonText;
}

const COLLECTOR_DISCOVERY_SOURCES = ["endpoint", "browser", "code_repository", "cloud", "network", "integration", "collector"] as const;

interface DiscoveredAiAssetInput {
	fingerprint: string;
	name: string;
	assetKind: string;
	vendor: string;
	environment: string;
	discoverySource: (typeof COLLECTOR_DISCOVERY_SOURCES)[number];
	ownerEmail: string | null;
	ownerName: string | null;
	vendorProvided: boolean;
	environmentProvided: boolean;
	dataClassesProvided: boolean;
	capabilitiesProvided: boolean;
	metadataProvided: boolean;
	dataClasses: string[];
	capabilities: string[];
	metadataJson: string;
}

/**
 * Ingests inventory reported by a customer-managed, read-only collector.
 * The collector credential scopes every write to the monitoring asset's
 * organization. New discoveries default to unsanctioned; only a human can
 * sanction them through the authenticated organization controls.
 */
export async function ingestDiscoveredAiAssets(request: Request, env: Env): Promise<Response> {
	const collector = await authenticateMonitoringIngest(request, env);
	if (!collector) return fail("Invalid discovery collector credential", 401);
	try {
		if (await ingestRateLimited(env, request, collector.id)) return fail("Too many discovery batches. Try again later.", 429);
	} catch {
		return fail("Service temporarily unavailable", 503);
	}

	const input = await readJsonBody(request, 64 * 1024);
	if (input instanceof Response) return input;
	if (!Array.isArray(input.assets) || input.assets.length < 1 || input.assets.length > 25) {
		return fail("assets must contain between 1 and 25 discovered assets", 400);
	}
	const defaultSource = input.discoverySource === undefined ? "collector" : asString(input.discoverySource, 30);
	if (!defaultSource || !(COLLECTOR_DISCOVERY_SOURCES as readonly string[]).includes(defaultSource)) {
		return fail("discoverySource is invalid", 400);
	}

	const normalized: DiscoveredAiAssetInput[] = [];
	const fingerprints = new Set<string>();
	for (const entry of input.assets) {
		if (!isRecord(entry)) return fail("Each discovered asset must be a JSON object", 400);
		const nameInput = asString(entry.name, 120);
		if (!nameInput) return fail("Each asset requires a name of 1 to 120 characters", 400);
		const name = redactAiText(nameInput);
		const assetKind = asString(entry.assetKind, 40);
		if (!assetKind || !(AI_ASSET_KINDS as readonly string[]).includes(assetKind)) return fail("assetKind is invalid", 400);
		const fingerprint = asString(entry.fingerprint, 200);
		if (!fingerprint || !/^[A-Za-z0-9._:-]{1,200}$/.test(fingerprint)) return fail("fingerprint must be a stable opaque identifier of 1 to 200 characters", 400);
		if (redactAiText(fingerprint) !== fingerprint) return fail("fingerprint must not contain credential-like values", 400);
		if (fingerprint.startsWith("monitoring-asset:")) return fail("The monitoring-asset fingerprint prefix is reserved", 400);
		if (fingerprints.has(fingerprint)) return fail("A discovery batch cannot contain duplicate fingerprints", 400);
		fingerprints.add(fingerprint);

		const vendorInput = entry.vendor === undefined || entry.vendor === "" ? "" : asString(entry.vendor, 120);
		if (vendorInput === null) return fail("vendor must be 120 characters or fewer", 400);
		const vendor = redactAiText(vendorInput);
		const environment = entry.environment === undefined ? collector.environment : asString(entry.environment, 20);
		if (!environment || !(AI_ENVIRONMENTS as readonly string[]).includes(environment)) return fail("environment is invalid", 400);
		const discoverySource = entry.discoverySource === undefined ? defaultSource : asString(entry.discoverySource, 30);
		if (!discoverySource || !(COLLECTOR_DISCOVERY_SOURCES as readonly string[]).includes(discoverySource)) return fail("discoverySource is invalid", 400);

		let ownerEmail: string | null = null;
		if (entry.ownerEmail !== undefined && entry.ownerEmail !== null && entry.ownerEmail !== "") {
			if (!validEmail(entry.ownerEmail)) return fail("ownerEmail is invalid", 400);
			ownerEmail = entry.ownerEmail.trim().toLowerCase();
		}
		const ownerNameInput = entry.ownerName === undefined || entry.ownerName === null || entry.ownerName === "" ? null : asString(entry.ownerName, 120);
		if (entry.ownerName !== undefined && entry.ownerName !== null && entry.ownerName !== "" && ownerNameInput === null) return fail("ownerName is invalid", 400);
		const ownerName = ownerNameInput === null ? null : redactAiText(ownerNameInput);

		const dataClassesInput = readStringArrayField(entry, "dataClasses", { maxItems: 30, maxLength: 80 });
		if (dataClassesInput === null) return fail("dataClasses must be an array of at most 30 short strings", 400);
		const dataClasses = redactAiStrings(dataClassesInput);
		const capabilitiesInput = readStringArrayField(entry, "capabilities", { maxItems: 30, maxLength: 80 });
		if (capabilitiesInput === null) return fail("capabilities must be an array of at most 30 short strings", 400);
		const capabilities = redactAiStrings(capabilitiesInput);
		const metadataJson = sanitizeMetadata(entry.metadata);
		if (metadataJson === null) return fail("metadata must be a JSON object of at most 16 KB", 400);

		normalized.push({
			fingerprint,
			name,
			assetKind,
			vendor: vendor ?? "",
			environment,
			discoverySource: discoverySource as DiscoveredAiAssetInput["discoverySource"],
			ownerEmail,
			ownerName,
			vendorProvided: entry.vendor !== undefined,
			environmentProvided: entry.environment !== undefined,
			dataClassesProvided: entry.dataClasses !== undefined,
			capabilitiesProvided: entry.capabilities !== undefined,
			metadataProvided: entry.metadata !== undefined,
			dataClasses,
			capabilities,
			metadataJson
		});
	}

	const existingRows = await Promise.all(normalized.map(item =>
		env.DB.prepare(`SELECT ${ASSET_COLUMNS} FROM ai_assets WHERE organization_id = ? AND fingerprint = ?`)
			.bind(collector.organization_id, item.fingerprint).first<AiAssetRow>()
	));
	const newCount = existingRows.filter(row => row === null).length;
	if (newCount > 0) {
		const blocked = await entitlementError(env, collector.organization_id, "assets", newCount);
		if (blocked) return blocked;
	}

	const now = nowSeconds();
	const statements = normalized.map((item, index) => {
		const existing = existingRows[index];
		if (!existing) {
			return env.DB.prepare(
				"INSERT INTO ai_assets (id, organization_id, fingerprint, name, asset_kind, vendor, environment, discovery_source, owner_email, owner_name, sanctioned, is_shadow, risk_score, risk_severity, data_classes_json, capabilities_json, metadata_json, state, first_seen_at, last_seen_at, created_by, created_at, updated_at) " +
				"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 1, 0, 'none', ?, ?, ?, 'active', ?, ?, NULL, ?, ?)"
			).bind(
				crypto.randomUUID(), collector.organization_id, item.fingerprint, item.name, item.assetKind, item.vendor,
				item.environment, item.discoverySource, item.ownerEmail, item.ownerName, stringifyArray(item.dataClasses),
				stringifyArray(item.capabilities), item.metadataJson, now, now, now, now
			);
		}
		const vendor = item.vendorProvided ? item.vendor : existing.vendor;
		const environment = item.environmentProvided ? item.environment : existing.environment;
		const dataClassesJson = item.dataClassesProvided ? stringifyArray(item.dataClasses) : existing.data_classes_json;
		const capabilitiesJson = item.capabilitiesProvided ? stringifyArray(item.capabilities) : existing.capabilities_json;
		const metadataJson = item.metadataProvided ? item.metadataJson : existing.metadata_json;
		return env.DB.prepare(
			"UPDATE ai_assets SET name = ?, asset_kind = ?, vendor = ?, environment = ?, discovery_source = ?, " +
			"owner_email = ?, owner_name = ?, is_shadow = ?, data_classes_json = ?, capabilities_json = ?, metadata_json = ?, last_seen_at = ?, updated_at = ? " +
			"WHERE id = ? AND organization_id = ?"
		).bind(
			item.name, item.assetKind, vendor, environment, item.discoverySource,
			item.ownerEmail ?? existing.owner_email, item.ownerName ?? existing.owner_name,
			existing.sanctioned === 1 ? 0 : 1, dataClassesJson, capabilitiesJson,
			metadataJson, now, now, existing.id, collector.organization_id
		);
	});

	try {
		await env.DB.batch(statements);
	} catch (error) {
		const message = error instanceof Error ? error.message : "";
		if (message.includes("entitlement_limit_exceeded")) return fail("Enterprise plan asset limit reached", 402);
		if (message.includes("contract_not_active")) return fail("The organization enterprise contract is not active", 403);
		throw error;
	}

	const assets: ReturnType<typeof publicAiAsset>[] = [];
	let assetsDiscovered = 0;
	let assetsUpdated = 0;
	let assetsUnchanged = 0;
	for (let index = 0; index < normalized.length; index++) {
		const item = normalized[index];
		const previous = existingRows[index];
		const asset = await env.DB.prepare(
			`SELECT ${ASSET_COLUMNS} FROM ai_assets WHERE organization_id = ? AND fingerprint = ?`
		).bind(collector.organization_id, item.fingerprint).first<AiAssetRow>();
		if (!asset) throw new Error("Discovered AI asset could not be loaded after ingest");

		const changedFields = previous
			? ([
				["name", previous.name, asset.name],
				["assetKind", previous.asset_kind, asset.asset_kind],
				["vendor", previous.vendor, asset.vendor],
				["environment", previous.environment, asset.environment],
				["discoverySource", previous.discovery_source, asset.discovery_source],
				["ownerEmail", previous.owner_email, asset.owner_email],
				["ownerName", previous.owner_name, asset.owner_name],
				["dataClasses", previous.data_classes_json, asset.data_classes_json],
				["capabilities", previous.capabilities_json, asset.capabilities_json],
				["metadata", previous.metadata_json, asset.metadata_json]
			] as Array<[string, unknown, unknown]>).filter(([, before, after]) => before !== after).map(([field]) => field)
			: [];

		if (!previous || changedFields.length > 0) {
			await runAiAssetAssessment(env, collector.organization_id, asset, {
				actorId: null,
				mcpApproved: asset.asset_kind === "mcp_server" ? false : undefined,
				now
			});
		}
		const refreshed = changedFields.length > 0 || !previous
			? await env.DB.prepare(`SELECT ${ASSET_COLUMNS} FROM ai_assets WHERE id = ? AND organization_id = ?`).bind(asset.id, collector.organization_id).first<AiAssetRow>()
			: asset;
		const output = refreshed ?? asset;
		assets.push(publicAiAsset(output));

		if (!previous) {
			assetsDiscovered++;
			await recordAuditEvent(env, collector.organization_id, null, "ai.asset_discovered", {
				asset_id: asset.id,
				collector_asset_id: collector.id,
				asset_kind: asset.asset_kind,
				discovery_source: asset.discovery_source,
				sanctioned: false
			});
			await recordAuditEvent(env, collector.organization_id, null, "ai.shadow_ai_detected", {
				asset_id: asset.id,
				asset_kind: asset.asset_kind,
				discovery_source: asset.discovery_source
			});
		} else if (changedFields.length > 0) {
			assetsUpdated++;
			await recordAuditEvent(env, collector.organization_id, null, "ai.asset_metadata_updated", {
				asset_id: asset.id,
				collector_asset_id: collector.id,
				changed_fields: changedFields,
				discovery_source: asset.discovery_source
			});
		} else {
			assetsUnchanged++;
		}
	}

	return json({
		assetsDiscovered,
		assetsUpdated,
		assetsUnchanged,
		assets
	}, 201);
}

export async function listAiAssets(request: Request, env: Env, orgId: string): Promise<Response> {
	const url = new URL(request.url);
	const kind = url.searchParams.get("kind");
	const shadow = url.searchParams.get("shadow");
	const severity = url.searchParams.get("severity");
	const limit = parseLimit(url.searchParams.get("limit"), 100, 500);
	const clauses: string[] = ["organization_id = ?"];
	const binds: (string | number)[] = [orgId];
	if (kind && (AI_ASSET_KINDS as readonly string[]).includes(kind)) {
		clauses.push("asset_kind = ?");
		binds.push(kind);
	}
	if (shadow === "true" || shadow === "false") {
		clauses.push("is_shadow = ?");
		binds.push(shadow === "true" ? 1 : 0);
	}
	if (severity && ["high", "medium", "low", "none"].includes(severity)) {
		clauses.push("risk_severity = ?");
		binds.push(severity);
	}
	binds.push(limit);
	const rows = await env.DB.prepare(
		`SELECT ${ASSET_COLUMNS} FROM ai_assets WHERE ${clauses.join(" AND ")} ORDER BY risk_score DESC, last_seen_at DESC LIMIT ?`
	).bind(...binds).all<AiAssetRow>();
	return json({ assets: rows.results.map(publicAiAsset), assetKinds: AI_ASSET_KINDS, discoverySources: AI_DISCOVERY_SOURCES });
}

export async function createAiAsset(request: Request, env: Env, orgId: string, session: SessionContext): Promise<Response> {
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	const nameInput = asString(input.name, 120);
	if (!nameInput) return fail("name of 1 to 120 characters is required", 400);
	const name = redactAiText(nameInput);
	const assetKind = asString(input.assetKind, 40);
	if (!assetKind || !(AI_ASSET_KINDS as readonly string[]).includes(assetKind)) return fail("assetKind is invalid", 400);
	const fingerprint = asString(input.fingerprint, 200) ?? `${assetKind}:${name}`.slice(0, 200);
	if (redactAiText(fingerprint) !== fingerprint) return fail("fingerprint must not contain credential-like values", 400);
	if (fingerprint.startsWith("monitoring-asset:")) return fail("The monitoring-asset fingerprint prefix is reserved", 400);
	const environment = input.environment === undefined ? "production" : asString(input.environment, 20);
	if (!environment || !(AI_ENVIRONMENTS as readonly string[]).includes(environment)) return fail("environment is invalid", 400);
	const discoverySource = input.discoverySource === undefined ? "manual" : asString(input.discoverySource, 20);
	if (!discoverySource || !(AI_DISCOVERY_SOURCES as readonly string[]).includes(discoverySource)) return fail("discoverySource is invalid", 400);
	const vendorInput = input.vendor === undefined ? "" : asString(input.vendor, 120);
	if (vendorInput === null) return fail("vendor must be 1 to 120 characters", 400);
	const vendor = redactAiText(vendorInput);
	let ownerEmail: string | null = null;
	if (input.ownerEmail !== undefined && input.ownerEmail !== null && input.ownerEmail !== "") {
		if (!validEmail(input.ownerEmail)) return fail("ownerEmail is invalid", 400);
		ownerEmail = input.ownerEmail.trim().toLowerCase();
	}
	const ownerNameInput = input.ownerName === undefined ? null : asString(input.ownerName, 120);
	if (input.ownerName !== undefined && input.ownerName !== null && ownerNameInput === null) return fail("ownerName must be 1 to 120 characters", 400);
	const ownerName = ownerNameInput === null ? null : redactAiText(ownerNameInput);
	const sanctioned = input.sanctioned === undefined ? false : input.sanctioned;
	if (typeof sanctioned !== "boolean") return fail("sanctioned must be a boolean", 400);
	if (sanctioned) {
		const member = await env.DB.prepare(
			"SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?"
		).bind(orgId, session.user.id).first<{ role: string }>();
		if (!member || !["owner", "admin"].includes(member.role)) {
			return fail("Only an organization owner or admin can approve an AI asset", 403);
		}
	}
	const dataClassesInput = readStringArrayField(input, "dataClasses");
	if (dataClassesInput === null) return fail("dataClasses must be an array of strings", 400);
	const dataClasses = redactAiStrings(dataClassesInput);
	const capabilitiesInput = readStringArrayField(input, "capabilities");
	if (capabilitiesInput === null) return fail("capabilities must be an array of strings", 400);
	const capabilities = redactAiStrings(capabilitiesInput);
	const metadataJson = sanitizeMetadata(input.metadata);
	if (metadataJson === null) return fail("metadata must be a JSON object of at most 16 KB", 400);

	const blocked = await entitlementError(env, orgId, "assets");
	if (blocked) return blocked;

	const duplicate = await env.DB.prepare("SELECT id FROM ai_assets WHERE organization_id = ? AND fingerprint = ?").bind(orgId, fingerprint).first<{ id: string }>();
	if (duplicate) return fail("An AI asset with this fingerprint already exists", 409);

	const now = nowSeconds();
	const id = crypto.randomUUID();
	const isShadow = sanctioned ? 0 : 1;
	await env.DB.prepare(
		"INSERT INTO ai_assets (id, organization_id, fingerprint, name, asset_kind, vendor, environment, discovery_source, owner_email, owner_name, sanctioned, is_shadow, risk_score, risk_severity, data_classes_json, capabilities_json, metadata_json, state, first_seen_at, last_seen_at, created_by, created_at, updated_at) " +
		"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'none', ?, ?, ?, 'active', ?, ?, ?, ?, ?)"
	).bind(id, orgId, fingerprint, name, assetKind, vendor, environment, discoverySource, ownerEmail, ownerName, sanctioned ? 1 : 0, isShadow, stringifyArray(dataClasses), stringifyArray(capabilities), metadataJson, now, now, session.user.id, now, now).run();
	const asset = await env.DB.prepare(`SELECT ${ASSET_COLUMNS} FROM ai_assets WHERE id = ? AND organization_id = ?`).bind(id, orgId).first<AiAssetRow>();
	if (!asset) return fail("AI asset could not be created", 500);
	await runAiAssetAssessment(env, orgId, asset, { actorId: session.user.id, now });
	const refreshed = await env.DB.prepare(`SELECT ${ASSET_COLUMNS} FROM ai_assets WHERE id = ? AND organization_id = ?`).bind(id, orgId).first<AiAssetRow>();
	await recordAuditEvent(env, orgId, session.user.id, "ai.asset_registered", { asset_id: id, asset_kind: assetKind, discovery_source: discoverySource, sanctioned });
	if (isShadow === 1) {
		await recordAuditEvent(env, orgId, session.user.id, "ai.shadow_ai_detected", { asset_id: id, asset_kind: assetKind, discovery_source: discoverySource });
	}
	return json({ asset: publicAiAsset(refreshed ?? asset) }, 201);
}

export async function getAiAsset(env: Env, orgId: string, assetId: string): Promise<Response> {
	const asset = await env.DB.prepare(`SELECT ${ASSET_COLUMNS} FROM ai_assets WHERE id = ? AND organization_id = ?`).bind(assetId, orgId).first<AiAssetRow>();
	if (!asset) return fail("AI asset not found", 404);
	const findings = await env.DB.prepare(
		`SELECT ${FINDING_COLUMNS} FROM ai_security_findings WHERE organization_id = ? AND asset_id = ? ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, rule_id`
	).bind(orgId, assetId).all<AiFindingRow>();
	const incidents = await env.DB.prepare(
		"SELECT COUNT(*) AS count FROM ai_incidents WHERE organization_id = ? AND asset_id = ? AND status IN ('open', 'investigating', 'contained')"
	).bind(orgId, assetId).first<{ count: number }>();
	return json({
		asset: publicAiAsset(asset),
		findings: findings.results.map(publicAiFinding),
		openIncidents: Number(incidents?.count ?? 0)
	});
}

export async function updateAiAsset(request: Request, env: Env, orgId: string, assetId: string, session: SessionContext): Promise<Response> {
	const asset = await env.DB.prepare(`SELECT ${ASSET_COLUMNS} FROM ai_assets WHERE id = ? AND organization_id = ?`).bind(assetId, orgId).first<AiAssetRow>();
	if (!asset) return fail("AI asset not found", 404);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;

	let name = asset.name;
	if (input.name !== undefined) {
		const nextInput = asString(input.name, 120);
		if (!nextInput) return fail("name must be 1 to 120 characters", 400);
		name = redactAiText(nextInput);
	}
	let vendor = asset.vendor;
	if (input.vendor !== undefined) {
		const nextInput = input.vendor === "" ? "" : asString(input.vendor, 120);
		if (nextInput === null) return fail("vendor must be 1 to 120 characters", 400);
		vendor = redactAiText(nextInput);
	}
	let environment = asset.environment;
	if (input.environment !== undefined) {
		const next = asString(input.environment, 20);
		if (!next || !(AI_ENVIRONMENTS as readonly string[]).includes(next)) return fail("environment is invalid", 400);
		environment = next;
	}
	let ownerEmail = asset.owner_email;
	if (input.ownerEmail !== undefined) {
		if (input.ownerEmail === null || input.ownerEmail === "") ownerEmail = null;
		else if (validEmail(input.ownerEmail)) ownerEmail = input.ownerEmail.trim().toLowerCase();
		else return fail("ownerEmail is invalid", 400);
	}
	let ownerName = asset.owner_name;
	if (input.ownerName !== undefined) {
		if (input.ownerName === null || input.ownerName === "") ownerName = null;
		else {
			const nextInput = asString(input.ownerName, 120);
			if (!nextInput) return fail("ownerName must be 1 to 120 characters", 400);
			ownerName = redactAiText(nextInput);
		}
	}
	let sanctioned = asset.sanctioned;
	if (input.sanctioned !== undefined) {
		if (typeof input.sanctioned !== "boolean") return fail("sanctioned must be a boolean", 400);
		const nextSanctioned = input.sanctioned ? 1 : 0;
		if (nextSanctioned !== asset.sanctioned) {
			const member = await env.DB.prepare(
				"SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?"
			).bind(orgId, session.user.id).first<{ role: string }>();
			if (!member || !["owner", "admin"].includes(member.role)) {
				return fail("Only an organization owner or admin can change AI asset approval", 403);
			}
		}
		sanctioned = nextSanctioned;
	}
	let state = asset.state;
	if (input.state !== undefined) {
		const next = asString(input.state, 20);
		if (!next || !(AI_ASSET_STATES as readonly string[]).includes(next)) return fail("state is invalid", 400);
		state = next;
	}
	let dataClassesJson = asset.data_classes_json;
	if (input.dataClasses !== undefined) {
		const next = readStringArrayField(input, "dataClasses");
		if (next === null) return fail("dataClasses must be an array of strings", 400);
		dataClassesJson = stringifyArray(redactAiStrings(next));
	}
	let capabilitiesJson = asset.capabilities_json;
	if (input.capabilities !== undefined) {
		const next = readStringArrayField(input, "capabilities");
		if (next === null) return fail("capabilities must be an array of strings", 400);
		capabilitiesJson = stringifyArray(redactAiStrings(next));
	}
	let metadataJson = asset.metadata_json;
	if (input.metadata !== undefined) {
		const next = sanitizeMetadata(input.metadata);
		if (next === null) return fail("metadata must be a JSON object of at most 16 KB", 400);
		metadataJson = next;
	}
	const now = nowSeconds();
	const isShadow = sanctioned ? 0 : 1;
	await env.DB.prepare(
		"UPDATE ai_assets SET name = ?, vendor = ?, environment = ?, owner_email = ?, owner_name = ?, sanctioned = ?, is_shadow = ?, data_classes_json = ?, capabilities_json = ?, metadata_json = ?, state = ?, updated_at = ? WHERE id = ? AND organization_id = ?"
	).bind(name, vendor, environment, ownerEmail, ownerName, sanctioned, isShadow, dataClassesJson, capabilitiesJson, metadataJson, state, now, assetId, orgId).run();
	const updated = await env.DB.prepare(`SELECT ${ASSET_COLUMNS} FROM ai_assets WHERE id = ? AND organization_id = ?`).bind(assetId, orgId).first<AiAssetRow>();
	if (!updated) return fail("AI asset not found", 404);
	await runAiAssetAssessment(env, orgId, updated, { actorId: session.user.id, now });
	const refreshed = await env.DB.prepare(`SELECT ${ASSET_COLUMNS} FROM ai_assets WHERE id = ? AND organization_id = ?`).bind(assetId, orgId).first<AiAssetRow>();
	await recordAuditEvent(env, orgId, session.user.id, "ai.asset_updated", { asset_id: assetId, sanctioned, state });
	return json({ asset: publicAiAsset(refreshed ?? updated) });
}

export async function deleteAiAsset(env: Env, orgId: string, assetId: string, session: SessionContext): Promise<Response> {
	const asset = await env.DB.prepare("SELECT id FROM ai_assets WHERE id = ? AND organization_id = ?").bind(assetId, orgId).first<{ id: string }>();
	if (!asset) return fail("AI asset not found", 404);
	await env.DB.prepare("DELETE FROM ai_assets WHERE id = ? AND organization_id = ?").bind(assetId, orgId).run();
	await recordAuditEvent(env, orgId, session.user.id, "ai.asset_deleted", { asset_id: assetId });
	return json({ deleted: true, assetId });
}

export async function assessAiAsset(env: Env, orgId: string, assetId: string, session: SessionContext): Promise<Response> {
	const asset = await env.DB.prepare(`SELECT ${ASSET_COLUMNS} FROM ai_assets WHERE id = ? AND organization_id = ?`).bind(assetId, orgId).first<AiAssetRow>();
	if (!asset) return fail("AI asset not found", 404);
	let mcpApproved: boolean | undefined;
	if (asset.asset_kind === "mcp_server") {
		const server = await env.DB.prepare("SELECT approval_status FROM ai_mcp_servers WHERE organization_id = ? AND endpoint = ?").bind(orgId, mcpEndpointFromFingerprint(asset.fingerprint)).first<{ approval_status: string }>();
		mcpApproved = server ? server.approval_status === "approved" : false;
	}
	const result = await runAiAssetAssessment(env, orgId, asset, { actorId: session.user.id, mcpApproved });
	const refreshed = await env.DB.prepare(`SELECT ${ASSET_COLUMNS} FROM ai_assets WHERE id = ? AND organization_id = ?`).bind(assetId, orgId).first<AiAssetRow>();
	const findings = await env.DB.prepare(
		`SELECT ${FINDING_COLUMNS} FROM ai_security_findings WHERE organization_id = ? AND asset_id = ? AND status = 'open' ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END`
	).bind(orgId, assetId).all<AiFindingRow>();
	await recordAuditEvent(env, orgId, session.user.id, "ai.asset_assessed", { asset_id: assetId, risk_score: result.riskScore, risk_severity: result.riskSeverity, open_findings: result.openFindings });
	return json({ riskScore: result.riskScore, riskSeverity: result.riskSeverity, openFindings: result.openFindings, asset: refreshed ? publicAiAsset(refreshed) : null, findings: findings.results.map(publicAiFinding) });
}

export async function listAiFindings(request: Request, env: Env, orgId: string): Promise<Response> {
	const url = new URL(request.url);
	const assetId = url.searchParams.get("assetId");
	const status = url.searchParams.get("status");
	const clauses: string[] = ["organization_id = ?"];
	const binds: string[] = [orgId];
	if (assetId) {
		clauses.push("asset_id = ?");
		binds.push(assetId);
	}
	if (status === "open" || status === "resolved") {
		clauses.push("status = ?");
		binds.push(status);
	}
	const rows = await env.DB.prepare(
		`SELECT ${FINDING_COLUMNS} FROM ai_security_findings WHERE ${clauses.join(" AND ")} ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, last_seen_at DESC LIMIT 500`
	).bind(...binds).all<AiFindingRow>();
	return json({ findings: rows.results.map(publicAiFinding) });
}

export async function shadowAiSummary(env: Env, orgId: string): Promise<Response> {
	const totals = await env.DB.prepare(
		"SELECT COUNT(*) AS total, SUM(CASE WHEN is_shadow = 1 THEN 1 ELSE 0 END) AS shadow, SUM(CASE WHEN is_shadow = 1 AND risk_severity = 'high' THEN 1 ELSE 0 END) AS shadow_high FROM ai_assets WHERE organization_id = ?"
	).bind(orgId).first<{ total: number; shadow: number; shadow_high: number }>();
	const byKind = await env.DB.prepare(
		"SELECT asset_kind, COUNT(*) AS count FROM ai_assets WHERE organization_id = ? AND is_shadow = 1 GROUP BY asset_kind ORDER BY count DESC"
	).bind(orgId).all<{ asset_kind: string; count: number }>();
	return json({
		total: Number(totals?.total ?? 0),
		shadowTotal: Number(totals?.shadow ?? 0),
		shadowHighRisk: Number(totals?.shadow_high ?? 0),
		byKind: byKind.results.map(row => ({ assetKind: row.asset_kind, count: Number(row.count) }))
	});
}

// ---------------------------------------------------------------------------
// MCP server governance
// ---------------------------------------------------------------------------

function mcpFingerprint(endpoint: string): string {
	return `mcp-server:${endpoint}`.slice(0, 200);
}

function mcpEndpointFromFingerprint(fingerprint: string): string {
	return fingerprint.startsWith("mcp-server:") ? fingerprint.slice("mcp-server:".length) : fingerprint;
}

export async function listAiMcpServers(env: Env, orgId: string): Promise<Response> {
	const rows = await env.DB.prepare(
		`SELECT ${MCP_COLUMNS} FROM ai_mcp_servers WHERE organization_id = ? ORDER BY CASE approval_status WHEN 'pending' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END, risk_score DESC, name`
	).bind(orgId).all<AiMcpServerRow>();
	return json({ mcpServers: rows.results.map(publicAiMcpServer), transports: AI_MCP_TRANSPORTS, approvalStatuses: AI_MCP_APPROVAL_STATUSES });
}

export async function getAiMcpServer(env: Env, orgId: string, serverId: string): Promise<Response> {
	const row = await env.DB.prepare(`SELECT ${MCP_COLUMNS} FROM ai_mcp_servers WHERE id = ? AND organization_id = ?`).bind(serverId, orgId).first<AiMcpServerRow>();
	return row ? json({ mcpServer: publicAiMcpServer(row) }) : fail("MCP server not found", 404);
}

async function upsertMcpAsset(env: Env, orgId: string, server: AiMcpServerRow, actorId: string | null, now: number): Promise<void> {
	const fingerprint = mcpFingerprint(server.endpoint);
	const existing = await env.DB.prepare(`SELECT ${ASSET_COLUMNS} FROM ai_assets WHERE organization_id = ? AND fingerprint = ?`).bind(orgId, fingerprint).first<AiAssetRow>();
	const dataClassesJson = server.data_classes_json;
	if (existing) {
		await env.DB.prepare("UPDATE ai_assets SET name = ?, last_seen_at = ?, data_classes_json = ?, updated_at = ? WHERE id = ? AND organization_id = ?")
			.bind(server.name, now, dataClassesJson, now, existing.id, orgId).run();
		const refreshed = await env.DB.prepare(`SELECT ${ASSET_COLUMNS} FROM ai_assets WHERE id = ? AND organization_id = ?`).bind(existing.id, orgId).first<AiAssetRow>();
		if (refreshed) await runAiAssetAssessment(env, orgId, refreshed, { actorId, mcpApproved: server.approval_status === "approved", now });
		return;
	}
	const assetId = crypto.randomUUID();
	await env.DB.prepare(
		"INSERT INTO ai_assets (id, organization_id, fingerprint, name, asset_kind, vendor, environment, discovery_source, sanctioned, is_shadow, risk_score, risk_severity, data_classes_json, capabilities_json, metadata_json, state, first_seen_at, last_seen_at, created_by, created_at, updated_at) " +
		"VALUES (?, ?, ?, ?, 'mcp_server', '', 'production', ?, 1, 0, 0, 'none', ?, '[]', '{}', 'active', ?, ?, ?, ?, ?)"
	).bind(assetId, orgId, fingerprint, server.name, server.discovery_source, dataClassesJson, now, now, actorId, now, now).run();
	const asset = await env.DB.prepare(`SELECT ${ASSET_COLUMNS} FROM ai_assets WHERE id = ? AND organization_id = ?`).bind(assetId, orgId).first<AiAssetRow>();
	if (asset) await runAiAssetAssessment(env, orgId, asset, { actorId, mcpApproved: server.approval_status === "approved", now });
}

export async function createAiMcpServer(request: Request, env: Env, orgId: string, session: SessionContext): Promise<Response> {
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	const nameInput = asString(input.name, 120);
	if (!nameInput) return fail("name of 1 to 120 characters is required", 400);
	const name = redactAiText(nameInput);
	const endpoint = asString(input.endpoint, 400);
	if (!endpoint) return fail("endpoint of 1 to 400 characters is required", 400);
	const transport = input.transport === undefined ? "streamable_http" : asString(input.transport, 20);
	if (!transport || !(AI_MCP_TRANSPORTS as readonly string[]).includes(transport)) return fail("transport is invalid", 400);
	if (transport !== "stdio") {
		try {
			const parsed = new URL(endpoint);
			if (parsed.protocol !== "https:") return fail("MCP endpoint must use https", 400);
			if (parsed.username || parsed.password || redactAiText(endpoint) !== endpoint) return fail("MCP endpoint must not embed credentials or tokens", 400);
		} catch {
			return fail("MCP endpoint must be a valid https URL", 400);
		}
	}
	const authRequired = input.authRequired === undefined ? true : input.authRequired;
	if (typeof authRequired !== "boolean") return fail("authRequired must be a boolean", 400);
	const toolsInput = readStringArrayField(input, "tools");
	if (toolsInput === null) return fail("tools must be an array of strings", 400);
	const tools = redactAiStrings(toolsInput);
	const dataClassesInput = readStringArrayField(input, "dataClasses");
	if (dataClassesInput === null) return fail("dataClasses must be an array of strings", 400);
	const dataClasses = redactAiStrings(dataClassesInput);

	const duplicate = await env.DB.prepare("SELECT id FROM ai_mcp_servers WHERE organization_id = ? AND endpoint = ?").bind(orgId, endpoint).first<{ id: string }>();
	if (duplicate) return fail("An MCP server with this endpoint already exists", 409);

	const now = nowSeconds();
	const id = crypto.randomUUID();
	const riskScore = clampScore(tools.length * 5 + (authRequired ? 0 : 25) + (dataClasses.length ? 10 : 0));
	await env.DB.prepare(
		"INSERT INTO ai_mcp_servers (id, organization_id, name, endpoint, transport, approval_status, auth_required, tools_json, approved_tools_json, data_classes_json, risk_score, discovery_source, first_seen_at, last_seen_at, created_by, created_at, updated_at) " +
		"VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, '[]', ?, ?, 'manual', ?, ?, ?, ?, ?)"
	).bind(id, orgId, name, endpoint, transport, authRequired ? 1 : 0, stringifyArray(tools), stringifyArray(dataClasses), riskScore, now, now, session.user.id, now, now).run();
	const server = await env.DB.prepare(`SELECT ${MCP_COLUMNS} FROM ai_mcp_servers WHERE id = ? AND organization_id = ?`).bind(id, orgId).first<AiMcpServerRow>();
	if (!server) return fail("MCP server could not be created", 500);
	await upsertMcpAsset(env, orgId, server, session.user.id, now);
	await recordAuditEvent(env, orgId, session.user.id, "ai.mcp_server_registered", { mcp_server_id: id, transport, auth_required: authRequired });
	return json({ mcpServer: publicAiMcpServer(server) }, 201);
}

export async function updateAiMcpServer(request: Request, env: Env, orgId: string, serverId: string, session: SessionContext): Promise<Response> {
	const server = await env.DB.prepare(`SELECT ${MCP_COLUMNS} FROM ai_mcp_servers WHERE id = ? AND organization_id = ?`).bind(serverId, orgId).first<AiMcpServerRow>();
	if (!server) return fail("MCP server not found", 404);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;

	let name = server.name;
	if (input.name !== undefined) {
		const nextInput = asString(input.name, 120);
		if (!nextInput) return fail("name must be 1 to 120 characters", 400);
		name = redactAiText(nextInput);
	}
	let approvalStatus = server.approval_status;
	if (input.approvalStatus !== undefined) {
		const next = asString(input.approvalStatus, 20);
		if (!next || !(AI_MCP_APPROVAL_STATUSES as readonly string[]).includes(next)) return fail("approvalStatus is invalid", 400);
		approvalStatus = next;
	}
	if (input.approvalStatus !== undefined || input.approvedTools !== undefined) {
		const member = await env.DB.prepare(
			"SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?"
		).bind(orgId, session.user.id).first<{ role: string }>();
		if (!member || !["owner", "admin"].includes(member.role)) {
			return fail("Only an organization owner or admin can approve MCP servers or change approved tools", 403);
		}
	}
	let approvedToolsJson = server.approved_tools_json;
	if (input.approvedTools !== undefined) {
		const nextInput = readStringArrayField(input, "approvedTools");
		if (nextInput === null) return fail("approvedTools must be an array of strings", 400);
		const next = redactAiStrings(nextInput);
		const declared = parseStringArray(server.tools_json);
		if (declared.length && next.some(tool => !declared.includes(tool))) return fail("approvedTools must be a subset of the server tools", 400);
		approvedToolsJson = stringifyArray(next);
	}
	let dataClassesJson = server.data_classes_json;
	if (input.dataClasses !== undefined) {
		const nextInput = readStringArrayField(input, "dataClasses");
		if (nextInput === null) return fail("dataClasses must be an array of strings", 400);
		dataClassesJson = stringifyArray(redactAiStrings(nextInput));
	}
	const now = nowSeconds();
	const approvalChanged = approvalStatus !== server.approval_status;
	const approvedBy = approvalChanged && approvalStatus === "approved" ? session.user.id : server.approved_by;
	const approvedAt = approvalChanged && approvalStatus === "approved" ? now : approvalStatus === "pending" ? null : server.approved_at;
	await env.DB.prepare(
		"UPDATE ai_mcp_servers SET name = ?, approval_status = ?, approved_tools_json = ?, data_classes_json = ?, approved_by = ?, approved_at = ?, updated_at = ? WHERE id = ? AND organization_id = ?"
	).bind(name, approvalStatus, approvedToolsJson, dataClassesJson, approvedBy, approvedAt, now, serverId, orgId).run();
	const updated = await env.DB.prepare(`SELECT ${MCP_COLUMNS} FROM ai_mcp_servers WHERE id = ? AND organization_id = ?`).bind(serverId, orgId).first<AiMcpServerRow>();
	if (!updated) return fail("MCP server not found", 404);
	if (approvalChanged) {
		await upsertMcpAsset(env, orgId, updated, session.user.id, now);
		await recordAuditEvent(env, orgId, session.user.id, "ai.mcp_server_approval_changed", { mcp_server_id: serverId, approval_status: approvalStatus });
	} else {
		await upsertMcpAsset(env, orgId, updated, session.user.id, now);
		await recordAuditEvent(env, orgId, session.user.id, "ai.mcp_server_updated", { mcp_server_id: serverId });
	}
	return json({ mcpServer: publicAiMcpServer(updated) });
}

export async function deleteAiMcpServer(env: Env, orgId: string, serverId: string, session: SessionContext): Promise<Response> {
	const server = await env.DB.prepare("SELECT id, endpoint FROM ai_mcp_servers WHERE id = ? AND organization_id = ?").bind(serverId, orgId).first<{ id: string; endpoint: string }>();
	if (!server) return fail("MCP server not found", 404);
	await env.DB.batch([
		env.DB.prepare("DELETE FROM ai_mcp_servers WHERE id = ? AND organization_id = ?").bind(serverId, orgId),
		env.DB.prepare("DELETE FROM ai_assets WHERE organization_id = ? AND fingerprint = ?").bind(orgId, mcpFingerprint(server.endpoint))
	]);
	await recordAuditEvent(env, orgId, session.user.id, "ai.mcp_server_deleted", { mcp_server_id: serverId });
	return json({ deleted: true, mcpServerId: serverId });
}

// ---------------------------------------------------------------------------
// Integration with the existing monitoring ingest assets
// ---------------------------------------------------------------------------

export interface MonitoringAssetReference {
	id: string;
	organization_id: string;
	name: string;
	asset_type: string;
	environment: string;
}

/**
 * Ensures an inventory row exists for a monitoring asset so runtime telemetry
 * from the existing per-asset ingest credential appears in AI security.
 */
export async function ensureAiAssetForMonitoringAsset(env: Env, asset: MonitoringAssetReference, now: number): Promise<AiAssetRow> {
	const fingerprint = `monitoring-asset:${asset.id}`.slice(0, 200);
	const existing = await env.DB.prepare(`SELECT ${ASSET_COLUMNS} FROM ai_assets WHERE organization_id = ? AND fingerprint = ?`).bind(asset.organization_id, fingerprint).first<AiAssetRow>();
	if (existing) {
		if (existing.created_by !== null || existing.discovery_source !== "collector") {
			throw new Error("Monitoring mirror fingerprint conflicts with an existing AI inventory asset");
		}
		await env.DB.prepare("UPDATE ai_assets SET name = ?, monitoring_asset_id = ?, last_seen_at = ?, updated_at = ? WHERE id = ? AND organization_id = ?")
			.bind(asset.name, asset.id, now, now, existing.id, asset.organization_id).run();
		return { ...existing, last_seen_at: now, updated_at: now };
	}
	const id = crypto.randomUUID();
	await env.DB.prepare(
		"INSERT INTO ai_assets (id, organization_id, fingerprint, name, asset_kind, vendor, environment, discovery_source, sanctioned, is_shadow, risk_score, risk_severity, data_classes_json, capabilities_json, metadata_json, state, first_seen_at, last_seen_at, created_by, created_at, updated_at, monitoring_asset_id) " +
		"VALUES (?, ?, ?, ?, ?, '', ?, 'collector', 1, 0, 0, 'none', '[]', '[]', '{}', 'active', ?, ?, NULL, ?, ?, ?)"
	).bind(id, asset.organization_id, fingerprint, asset.name, assetKindForMonitoringType(asset.asset_type), asset.environment, now, now, now, now, asset.id).run();
	const row = await env.DB.prepare(`SELECT ${ASSET_COLUMNS} FROM ai_assets WHERE id = ? AND organization_id = ?`).bind(id, asset.organization_id).first<AiAssetRow>();
	if (!row) throw new Error("AI asset registration failed");
	return row;
}

// ---------------------------------------------------------------------------
// Organization AI security overview
// ---------------------------------------------------------------------------

export async function aiSecurityStatus(env: Env, orgId: string): Promise<Response> {
	const assets = await env.DB.prepare(
		"SELECT COUNT(*) AS total, SUM(CASE WHEN is_shadow = 1 THEN 1 ELSE 0 END) AS shadow, SUM(CASE WHEN risk_severity = 'high' THEN 1 ELSE 0 END) AS high FROM ai_assets WHERE organization_id = ? AND state = 'active'"
	).bind(orgId).first<{ total: number; shadow: number; high: number }>();
	const findings = await env.DB.prepare(
		"SELECT COUNT(*) AS open, SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END) AS high FROM ai_security_findings WHERE organization_id = ? AND status = 'open'"
	).bind(orgId).first<{ open: number; high: number }>();
	const inspections = await env.DB.prepare(
		"SELECT COUNT(*) AS total, SUM(CASE WHEN severity IN ('high', 'medium') THEN 1 ELSE 0 END) AS flagged FROM ai_inspections WHERE organization_id = ? AND created_at >= ?"
	).bind(orgId, nowSeconds() - 86400).first<{ total: number; flagged: number }>();
	const incidents = await env.DB.prepare(
		"SELECT COUNT(*) AS active, SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END) AS high FROM ai_incidents WHERE organization_id = ? AND status IN ('open', 'investigating', 'contained')"
	).bind(orgId).first<{ active: number; high: number }>();
	const mcp = await env.DB.prepare(
		"SELECT COUNT(*) AS total, SUM(CASE WHEN approval_status = 'pending' THEN 1 ELSE 0 END) AS pending FROM ai_mcp_servers WHERE organization_id = ?"
	).bind(orgId).first<{ total: number; pending: number }>();
	const approval = await env.DB.prepare(
		"SELECT COUNT(*) AS pending FROM ai_enforcement_approvals WHERE organization_id = ? AND status = 'pending'"
	).bind(orgId).first<{ pending: number }>();
	const gateway = await env.DB.prepare("SELECT mode, allow_blocking FROM ai_gateway_config WHERE organization_id = ?").bind(orgId).first<{ mode: string; allow_blocking: number }>();
	const overallSeverity = highestSeverity([
		Number(assets?.high ?? 0) > 0 ? "high" : "none",
		Number(findings?.high ?? 0) > 0 ? "high" : "none",
		Number(incidents?.high ?? 0) > 0 ? "high" : "none"
	]);
	return json({
		assets: { total: Number(assets?.total ?? 0), shadow: Number(assets?.shadow ?? 0), highRisk: Number(assets?.high ?? 0) },
		findings: { open: Number(findings?.open ?? 0), high: Number(findings?.high ?? 0) },
		inspections24h: { total: Number(inspections?.total ?? 0), flagged: Number(inspections?.flagged ?? 0) },
		incidents: { active: Number(incidents?.active ?? 0), high: Number(incidents?.high ?? 0) },
		mcpServers: { total: Number(mcp?.total ?? 0), pendingApproval: Number(mcp?.pending ?? 0) },
		pendingApprovals: Number(approval?.pending ?? 0),
		gateway: { mode: gateway?.mode ?? "monitor", allowBlocking: gateway?.allow_blocking === 1 },
		overallSeverity,
		severityRank: severityRank(overallSeverity)
	});
}
