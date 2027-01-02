import type { Env } from "./types";
import { nowSeconds } from "./http";
import { recordAuditEvent } from "./audit";
import { redactSecrets } from "./siem";

const DEFAULT_CHAT_RETENTION_DAYS = 30;
const DEFAULT_ASSESSMENT_RETENTION_DAYS = 365;
const DEFAULT_MONITORING_RETENTION_DAYS = 90;
const ACCEPTED_INVITATION_RETENTION_SECONDS = 30 * 86400;

function boundedDays(value: unknown, fallback: number, maximum: number): number {
	const parsed = typeof value === "string" && /^\d+$/.test(value.trim()) ? Number(value.trim()) : typeof value === "number" ? value : Number.NaN;
	return Number.isInteger(parsed) && parsed >= 1 && parsed <= maximum ? parsed : fallback;
}

export function deploymentChatRetentionDays(env: Pick<Env, "CHAT_RETENTION_DAYS">): number {
	return boundedDays(env.CHAT_RETENTION_DAYS, DEFAULT_CHAT_RETENTION_DAYS, 365);
}

function organizationRetention(env: Env, row: { chat_retention_days?: number | null; assessment_retention_days?: number | null; monitoring_retention_days?: number | null; ai_security_retention_days?: number | null }) {
	const chatDays = boundedDays(row.chat_retention_days, deploymentChatRetentionDays(env), 365);
	const assessmentDays = boundedDays(row.assessment_retention_days, DEFAULT_ASSESSMENT_RETENTION_DAYS, 3650);
	const monitoringDays = boundedDays(row.monitoring_retention_days, DEFAULT_MONITORING_RETENTION_DAYS, 3650);
	const aiSecurityDays = boundedDays(row.ai_security_retention_days, 180, 3650);
	return { chatDays, assessmentDays, monitoringDays, aiSecurityDays };
}

export interface MaintenanceResult {
	sessionsRemoved: number;
	resetsRemoved: number;
	invitationsRemoved: number;
	rateLimitsRemoved: number;
	mfaChallengesRemoved: number;
	ssoStatesRemoved: number;
	samlStatesRemoved: number;
	samlCacheRowsRemoved: number;
	outboxRowsRemoved: number;
	chatRemoved: number;
	assessmentsRemoved: number;
	monitoringObservationsRemoved: number;
	monitoringIncidentsRemoved: number;
	failedOrganizations: number;
	generatedAt: number;
}

export async function runScheduledMaintenance(env: Env, now = nowSeconds()): Promise<MaintenanceResult> {
	const invitationCutoff = now - ACCEPTED_INVITATION_RETENTION_SECONDS;
	const outboxCutoff = now - 30 * 86400;
	const deadLetterCutoff = now - 180 * 86400;
	const cleanup = await env.DB.batch([
		env.DB.prepare("DELETE FROM sessions WHERE expires_at <= ?").bind(now),
		env.DB.prepare("DELETE FROM password_resets WHERE expires_at <= ? OR used_at IS NOT NULL").bind(now),
		env.DB.prepare("DELETE FROM invitations WHERE expires_at <= ? OR (accepted_at IS NOT NULL AND accepted_at <= ?)").bind(now, invitationCutoff),
		env.DB.prepare("DELETE FROM rate_limits WHERE expires_at <= ?").bind(now),
		env.DB.prepare("DELETE FROM mfa_challenges WHERE expires_at <= ?").bind(now),
		env.DB.prepare("DELETE FROM oidc_login_states WHERE expires_at <= ?").bind(now),
		env.DB.prepare("DELETE FROM saml_login_states WHERE expires_at <= ?").bind(now),
		env.DB.prepare("DELETE FROM saml_cache WHERE expires_at <= ?").bind(now * 1000),
		env.DB.prepare("DELETE FROM security_event_outbox WHERE status IN ('delivered', 'skipped') AND created_at <= ?").bind(outboxCutoff),
		env.DB.prepare("DELETE FROM security_event_outbox WHERE status = 'dead_letter' AND created_at <= ?").bind(deadLetterCutoff)
	]);
	const changes = cleanup.map(result => result.meta.changes ?? 0);
	// Process organizations in stable keyset pages so a large tenant fleet does
	// not require loading every organization row into Worker memory at once.
	let lastOrganizationId = "";
	let chatRemoved = 0;
	let assessmentsRemoved = 0;
	let monitoringObservationsRemoved = 0;
	let monitoringIncidentsRemoved = 0;
	let failedOrganizations = 0;
	while (true) {
		const page = await env.DB.prepare(
			"SELECT id, chat_retention_days, assessment_retention_days, monitoring_retention_days FROM organizations WHERE id > ? ORDER BY id LIMIT 100"
		).bind(lastOrganizationId).all<{ id: string; chat_retention_days: number | null; assessment_retention_days: number | null; monitoring_retention_days: number | null }>();
		if (page.results.length === 0) break;
		for (const organization of page.results) {
			lastOrganizationId = organization.id;
			try {
			const retention = organizationRetention(env, organization);
			const chatCutoff = now - retention.chatDays * 86400;
			const assessmentCutoff = now - retention.assessmentDays * 86400;
			const monitoringCutoff = now - retention.monitoringDays * 86400;
			const results = await env.DB.batch([
				env.DB.prepare(
					"DELETE FROM chat_conversations WHERE organization_id = ? AND (expires_at <= ? OR updated_at <= ? OR user_id NOT IN (SELECT user_id FROM organization_members WHERE organization_id = ?))"
				).bind(organization.id, now, chatCutoff, organization.id),
				env.DB.prepare("DELETE FROM assessments WHERE organization_id = ? AND created_at <= ?").bind(organization.id, assessmentCutoff),
				env.DB.prepare("DELETE FROM monitoring_observations WHERE organization_id = ? AND received_at <= ?").bind(organization.id, monitoringCutoff),
				env.DB.prepare("DELETE FROM monitoring_incidents WHERE organization_id = ? AND status = 'resolved' AND resolved_at IS NOT NULL AND resolved_at <= ?").bind(organization.id, monitoringCutoff)
			]);
			const removedChat = results[0]?.meta.changes ?? 0;
			const removedAssessments = results[1]?.meta.changes ?? 0;
			const removedObservations = results[2]?.meta.changes ?? 0;
			const removedIncidents = results[3]?.meta.changes ?? 0;
			chatRemoved += removedChat;
			assessmentsRemoved += removedAssessments;
			monitoringObservationsRemoved += removedObservations;
			monitoringIncidentsRemoved += removedIncidents;
			if (removedChat > 0 || removedAssessments > 0 || removedObservations > 0 || removedIncidents > 0) {
				await recordAuditEvent(env, organization.id, null, "data.scheduled_retention_purged", {
					chat_conversations_removed: removedChat,
					assessments_removed: removedAssessments,
					monitoring_observations_removed: removedObservations,
					monitoring_incidents_removed: removedIncidents
				}, { createdAt: now, queueOutbox: false });
			}
			} catch (error) {
				failedOrganizations += 1;
				console.error(JSON.stringify({
					event: "scheduled_retention_organization_failed",
					errorName: error instanceof Error ? error.name : "UnknownError"
				}));
			}
		}
	}
	return {
		sessionsRemoved: changes[0] ?? 0,
		resetsRemoved: changes[1] ?? 0,
		invitationsRemoved: changes[2] ?? 0,
		rateLimitsRemoved: changes[3] ?? 0,
		mfaChallengesRemoved: changes[4] ?? 0,
		ssoStatesRemoved: changes[5] ?? 0,
		samlStatesRemoved: changes[6] ?? 0,
		samlCacheRowsRemoved: changes[7] ?? 0,
		outboxRowsRemoved: (changes[8] ?? 0) + (changes[9] ?? 0),
		chatRemoved,
		assessmentsRemoved,
		monitoringObservationsRemoved,
		monitoringIncidentsRemoved,
		failedOrganizations,
		generatedAt: now
	};
}

export async function purgeOrganizationData(env: Env, orgId: string, actorId: string, now = nowSeconds()) {
	const organization = await env.DB.prepare(
		"SELECT chat_retention_days, assessment_retention_days, monitoring_retention_days, ai_security_retention_days FROM organizations WHERE id = ?"
	).bind(orgId).first<{ chat_retention_days: number | null; assessment_retention_days: number | null; monitoring_retention_days: number | null; ai_security_retention_days: number | null }>();
	if (!organization) return null;
	const retention = organizationRetention(env, organization);
	const chatCutoff = now - retention.chatDays * 86400;
	const assessmentCutoff = now - retention.assessmentDays * 86400;
	const monitoringCutoff = now - retention.monitoringDays * 86400;
	const aiSecurityCutoff = now - retention.aiSecurityDays * 86400;
	const invitationCutoff = now - ACCEPTED_INVITATION_RETENTION_SECONDS;
	const results = await env.DB.batch([
		env.DB.prepare(
			"DELETE FROM chat_conversations WHERE organization_id = ? AND (expires_at <= ? OR updated_at <= ? OR user_id NOT IN (SELECT user_id FROM organization_members WHERE organization_id = ?))"
		).bind(orgId, now, chatCutoff, orgId),
		env.DB.prepare("DELETE FROM assessments WHERE organization_id = ? AND created_at <= ?").bind(orgId, assessmentCutoff),
		env.DB.prepare("DELETE FROM invitations WHERE organization_id = ? AND (expires_at <= ? OR (accepted_at IS NOT NULL AND accepted_at <= ?))").bind(orgId, now, invitationCutoff),
		env.DB.prepare("DELETE FROM monitoring_observations WHERE organization_id = ? AND received_at <= ?").bind(orgId, monitoringCutoff),
		env.DB.prepare("DELETE FROM monitoring_incidents WHERE organization_id = ? AND status = 'resolved' AND resolved_at IS NOT NULL AND resolved_at <= ?").bind(orgId, monitoringCutoff),
		env.DB.prepare("DELETE FROM ai_inspections WHERE organization_id = ? AND created_at <= ?").bind(orgId, aiSecurityCutoff),
		env.DB.prepare("DELETE FROM ai_traces WHERE organization_id = ? AND created_at <= ?").bind(orgId, aiSecurityCutoff),
		env.DB.prepare("DELETE FROM ai_security_findings WHERE organization_id = ? AND status = 'resolved' AND updated_at <= ?").bind(orgId, aiSecurityCutoff),
		env.DB.prepare("DELETE FROM ai_incidents WHERE organization_id = ? AND status IN ('resolved', 'closed') AND updated_at <= ?").bind(orgId, aiSecurityCutoff),
		env.DB.prepare("DELETE FROM ai_enforcement_approvals WHERE organization_id = ? AND status IN ('approved', 'denied', 'expired') AND updated_at <= ?").bind(orgId, aiSecurityCutoff)
	]);
	const summary = {
		chat_conversations_removed: results[0]?.meta.changes ?? 0,
		assessments_removed: results[1]?.meta.changes ?? 0,
		invitations_removed: results[2]?.meta.changes ?? 0,
		monitoring_observations_removed: results[3]?.meta.changes ?? 0,
		monitoring_incidents_removed: results[4]?.meta.changes ?? 0,
		ai_inspections_removed: results[5]?.meta.changes ?? 0,
		ai_traces_removed: results[6]?.meta.changes ?? 0,
		ai_resolved_findings_removed: results[7]?.meta.changes ?? 0,
		ai_closed_incidents_removed: results[8]?.meta.changes ?? 0,
		ai_decided_approvals_removed: results[9]?.meta.changes ?? 0,
		generatedAt: now
	};
	await recordAuditEvent(env, orgId, actorId, "data.retention_purged", summary);
	return summary;
}

export async function organizationGovernanceSummary(env: Env, orgId: string) {
	const organization = await env.DB.prepare(
		"SELECT id, name, created_at, assessment_retention_days, chat_retention_days, monitoring_retention_days, ai_security_retention_days, require_mfa FROM organizations WHERE id = ?"
	).bind(orgId).first<{ id: string; name: string; created_at: number; assessment_retention_days: number; chat_retention_days: number | null; monitoring_retention_days: number; ai_security_retention_days: number; require_mfa: number }>();
	if (!organization) return null;
	const counts = await env.DB.batch([
		env.DB.prepare("SELECT COUNT(*) AS count FROM organization_members WHERE organization_id = ?").bind(orgId),
		env.DB.prepare("SELECT COUNT(*) AS count FROM invitations WHERE organization_id = ? AND accepted_at IS NULL AND expires_at > ?").bind(orgId, nowSeconds()),
		env.DB.prepare("SELECT COUNT(*) AS count FROM assessments WHERE organization_id = ?").bind(orgId),
		env.DB.prepare("SELECT COUNT(*) AS count FROM chat_conversations WHERE organization_id = ?").bind(orgId),
		env.DB.prepare("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ?").bind(orgId),
		env.DB.prepare("SELECT COUNT(*) AS count FROM audit_archives WHERE organization_id = ?").bind(orgId),
		env.DB.prepare("SELECT COUNT(*) AS count FROM api_keys WHERE organization_id = ? AND revoked_at IS NULL AND expires_at > ?").bind(orgId, nowSeconds()),
		env.DB.prepare("SELECT COUNT(*) AS count FROM scim_tokens WHERE organization_id = ? AND revoked_at IS NULL").bind(orgId),
		env.DB.prepare("SELECT COUNT(*) AS count FROM security_event_outbox WHERE organization_id = ? AND status = 'pending'").bind(orgId),
		env.DB.prepare("SELECT COUNT(*) AS count FROM security_event_outbox WHERE organization_id = ? AND status = 'dead_letter'").bind(orgId),
		env.DB.prepare("SELECT COUNT(*) AS count FROM monitoring_assets WHERE organization_id = ?").bind(orgId),
		env.DB.prepare("SELECT COUNT(*) AS count FROM monitoring_incidents WHERE organization_id = ? AND status IN ('open', 'acknowledged')").bind(orgId),
		env.DB.prepare("SELECT COUNT(*) AS count FROM monitoring_observations WHERE organization_id = ?").bind(orgId),
		env.DB.prepare("SELECT COUNT(*) AS count FROM scim_groups WHERE organization_id = ?").bind(orgId),
		env.DB.prepare("SELECT COUNT(*) AS count FROM ai_assets WHERE organization_id = ?").bind(orgId),
		env.DB.prepare("SELECT COUNT(*) AS count FROM ai_security_findings WHERE organization_id = ?").bind(orgId),
		env.DB.prepare("SELECT COUNT(*) AS count FROM ai_mcp_servers WHERE organization_id = ?").bind(orgId),
		env.DB.prepare("SELECT COUNT(*) AS count FROM ai_traces WHERE organization_id = ?").bind(orgId),
		env.DB.prepare("SELECT COUNT(*) AS count FROM ai_inspections WHERE organization_id = ?").bind(orgId),
		env.DB.prepare("SELECT COUNT(*) AS count FROM ai_incidents WHERE organization_id = ?").bind(orgId),
		env.DB.prepare("SELECT COUNT(*) AS count FROM ai_enforcement_approvals WHERE organization_id = ? AND status = 'pending'").bind(orgId)
	]);
	const value = (index: number): number => Number((counts[index]?.results?.[0] as { count?: number } | undefined)?.count ?? 0);
	const sso = await env.DB.prepare("SELECT enabled FROM organization_sso_configs WHERE organization_id = ?").bind(orgId).first<{ enabled: number }>();
	const siem = await env.DB.prepare("SELECT enabled FROM organization_siem_webhooks WHERE organization_id = ?").bind(orgId).first<{ enabled: number }>();
	return {
		organization: {
			...organization,
			require_mfa: organization.require_mfa === 1,
			effective_chat_retention_days: organizationRetention(env, organization).chatDays,
			effective_monitoring_retention_days: organizationRetention(env, organization).monitoringDays,
			effective_ai_security_retention_days: organizationRetention(env, organization).aiSecurityDays
		},
		counts: {
			members: value(0),
			pendingInvitations: value(1),
			assessments: value(2),
			chatConversations: value(3),
			auditLogs: value(4),
			auditArchives: value(5),
			activeApiKeys: value(6),
			activeScimTokens: value(7),
			outboxPending: value(8),
			outboxDeadLetter: value(9),
			monitoringAssets: value(10),
			activeMonitoringIncidents: value(11),
			monitoringObservations: value(12),
			scimGroups: value(13),
			aiAssets: value(14),
			aiSecurityFindings: value(15),
			aiMcpServers: value(16),
			aiTraces: value(17),
			aiInspections: value(18),
			aiIncidents: value(19),
			aiPendingApprovals: value(20)
		},
		features: {
			ssoConfigured: Boolean(sso),
			ssoEnabled: Boolean(sso?.enabled),
			siemConfigured: Boolean(siem),
			siemEnabled: Boolean(siem?.enabled)
		}
	};
}

export async function exportOrganizationData(env: Env, orgId: string) {
	const governance = await organizationGovernanceSummary(env, orgId);
	if (!governance) return null;
	const members = await env.DB.prepare(
		"SELECT u.id AS user_id, u.email, u.display_name, m.role, m.joined_at FROM organization_members m JOIN users u ON u.id = m.user_id WHERE m.organization_id = ? ORDER BY u.email"
	).bind(orgId).all();
	const invitations = await env.DB.prepare(
		"SELECT id, email, role, created_at, expires_at, accepted_at FROM invitations WHERE organization_id = ? ORDER BY created_at DESC LIMIT 500"
	).bind(orgId).all();
	const assessments = await env.DB.prepare(
		"SELECT id, created_by, outcome, severity, findings_json, rule_version, created_at FROM assessments WHERE organization_id = ? ORDER BY created_at DESC LIMIT 500"
	).bind(orgId).all();
	const apiKeys = await env.DB.prepare(
		"SELECT id, name, key_prefix, scopes_json, created_by, created_at, expires_at, revoked_at, rotated_at, last_used_at FROM api_keys WHERE organization_id = ? ORDER BY created_at DESC"
	).bind(orgId).all();
	const scimTokens = await env.DB.prepare(
		"SELECT id, name, token_prefix, role, created_by, created_at, revoked_at, last_used_at FROM scim_tokens WHERE organization_id = ? ORDER BY created_at DESC"
	).bind(orgId).all();
	const sso = await env.DB.prepare(
		"SELECT provider_name, issuer, client_id, scopes, enabled, auto_provision, default_role, created_at, updated_at FROM organization_sso_configs WHERE organization_id = ?"
	).bind(orgId).first();
	const siem = await env.DB.prepare(
		"SELECT url, enabled, subscribed_events_json, created_at, updated_at, last_delivery_at, last_status FROM organization_siem_webhooks WHERE organization_id = ?"
	).bind(orgId).first();
	const archives = await env.DB.prepare(
		"SELECT id, period_start, period_end, event_count, digest_sha256, hmac_sha256, created_at FROM audit_archives WHERE organization_id = ? ORDER BY created_at DESC"
	).bind(orgId).all();
	const monitoringAssets = await env.DB.prepare(
		"SELECT id, name, asset_type, description, environment, criticality, state, ingest_token_prefix, created_at, updated_at, last_seen_at, security_status, last_risk_severity, last_risk_score, last_outcome FROM monitoring_assets WHERE organization_id = ? ORDER BY created_at DESC"
	).bind(orgId).all();
	const monitoringIncidents = await env.DB.prepare(
		"SELECT id, asset_id, dedupe_key, title, description, severity, status, first_seen_at, last_seen_at, observation_count, acknowledged_at, resolved_at, created_at, updated_at FROM monitoring_incidents WHERE organization_id = ? ORDER BY last_seen_at DESC LIMIT 500"
	).bind(orgId).all();
	const monitoringObservations = await env.DB.prepare(
		"SELECT id, asset_id, observed_at, received_at, source, observation_type, summary, redacted_evidence_json, outcome, severity, risk_score, previous_severity, previous_risk_score, risk_changed, findings_json, finding_count FROM monitoring_observations WHERE organization_id = ? ORDER BY received_at DESC LIMIT 500"
	).bind(orgId).all();
	const saml = await env.DB.prepare(
		"SELECT provider_name, idp_entity_id, sso_url, idp_certificate, enabled, auto_provision, default_role, created_at, updated_at FROM organization_saml_configs WHERE organization_id = ?"
	).bind(orgId).first();
	const scimGroups = await env.DB.prepare(
		"SELECT group_id, external_id, display_name, created_at, updated_at FROM scim_groups WHERE organization_id = ? ORDER BY display_name"
	).bind(orgId).all();
	const scimGroupMembers = await env.DB.prepare(
		"SELECT group_id, user_id, created_at FROM scim_group_members WHERE organization_id = ? ORDER BY group_id, user_id"
	).bind(orgId).all();
	const scimGroupRoleMappings = await env.DB.prepare(
		"SELECT group_id, role, created_by, created_at, updated_at FROM scim_group_role_mappings WHERE organization_id = ? ORDER BY group_id"
	).bind(orgId).all();
	const contract = await env.DB.prepare(
		"SELECT contract_reference, plan_code, status, seat_limit, asset_limit, assessment_monthly_limit, observation_monthly_limit, billing_contact_email, billing_notes, effective_from, effective_until, created_at, updated_at FROM organization_contracts WHERE organization_id = ?"
	).bind(orgId).first();
	const usageEvents = await env.DB.prepare(
		"SELECT metric, quantity, source_id, period_start, occurred_at FROM organization_usage_events WHERE organization_id = ? ORDER BY occurred_at DESC LIMIT 5000"
	).bind(orgId).all();
	// AI exports include only organization-scoped, already-redacted evidence.
	// Credential hashes, ingest-token hashes, encrypted provider secrets and
	// raw prompts/responses are intentionally excluded.
	const aiAssets = await env.DB.prepare(
		"SELECT id, fingerprint, name, asset_kind, vendor, environment, discovery_source, owner_email, owner_name, sanctioned, is_shadow, risk_score, risk_severity, data_classes_json, capabilities_json, metadata_json, state, first_seen_at, last_seen_at, created_by, created_at, updated_at FROM ai_assets WHERE organization_id = ? ORDER BY last_seen_at DESC LIMIT 1000"
	).bind(orgId).all();
	const aiFindings = await env.DB.prepare(
		"SELECT id, asset_id, rule_id, category, title, severity, evidence, recommendation, status, first_seen_at, last_seen_at, created_at, updated_at FROM ai_security_findings WHERE organization_id = ? ORDER BY last_seen_at DESC LIMIT 5000"
	).bind(orgId).all();
	const aiMcpServers = await env.DB.prepare(
		"SELECT id, name, endpoint, transport, approval_status, auth_required, tools_json, approved_tools_json, data_classes_json, risk_score, discovery_source, approved_by, approved_at, first_seen_at, last_seen_at, created_by, created_at, updated_at FROM ai_mcp_servers WHERE organization_id = ? ORDER BY last_seen_at DESC LIMIT 1000"
	).bind(orgId).all();
	const aiTraces = await env.DB.prepare(
		"SELECT id, trace_ref, asset_id, actor_type, actor_ref, intent, status, step_count, tool_call_count, risk_score, risk_severity, intent_alignment, started_at, ended_at, summary, metadata_json, created_at FROM ai_traces WHERE organization_id = ? ORDER BY started_at DESC LIMIT 1000"
	).bind(orgId).all();
	const aiTraceSteps = await env.DB.prepare(
		"SELECT s.id, s.trace_id, s.step_index, s.step_type, s.name, s.target, s.direction, s.risk_score, s.decision, s.redacted_evidence_json, s.occurred_at FROM ai_trace_steps s JOIN ai_traces t ON t.id = s.trace_id AND t.organization_id = s.organization_id WHERE s.organization_id = ? ORDER BY s.occurred_at DESC LIMIT 5000"
	).bind(orgId).all();
	const aiInspections = await env.DB.prepare(
		"SELECT id, asset_id, trace_ref, idempotency_key, direction, content_type, byte_size, redacted_excerpt, detected_categories_json, severity, risk_score, policy_decision, matched_policy_ids_json, enforcement_applied, source, created_at FROM ai_inspections WHERE organization_id = ? ORDER BY created_at DESC LIMIT 5000"
	).bind(orgId).all();
	const aiPolicies = await env.DB.prepare(
		"SELECT id, name, description, policy_type, enabled, enforcement_mode, severity, rules_json, created_by, created_at, updated_at FROM ai_policies WHERE organization_id = ? ORDER BY name LIMIT 1000"
	).bind(orgId).all();
	const aiIncidents = await env.DB.prepare(
		"SELECT id, dedupe_key, title, description, category, severity, status, asset_id, trace_ref, risk_score, assignee_user_id, first_seen_at, last_seen_at, occurrence_count, created_by, created_at, updated_at FROM ai_incidents WHERE organization_id = ? ORDER BY last_seen_at DESC LIMIT 2000"
	).bind(orgId).all();
	const aiIncidentHistory = await env.DB.prepare(
		"SELECT id, incident_id, actor_user_id, action, from_status, to_status, note, created_at FROM ai_incident_history WHERE organization_id = ? ORDER BY created_at DESC LIMIT 5000"
	).bind(orgId).all();
	const aiGateway = await env.DB.prepare(
		"SELECT mode, mcp_deny_by_default, require_mcp_auth, allow_blocking, authorized_by, authorized_at, created_at, updated_at FROM ai_gateway_config WHERE organization_id = ?"
	).bind(orgId).first();
	const aiApprovals = await env.DB.prepare(
		"SELECT id, action, target_type, target_id, reason, status, requested_by, requested_at, decided_by, decided_at, decision_note, expires_at, created_at, updated_at FROM ai_enforcement_approvals WHERE organization_id = ? ORDER BY requested_at DESC LIMIT 2000"
	).bind(orgId).all();
	const data = {
		product: "AgentGuard Global",
		exportedAt: new Date().toISOString(),
		organizationId: orgId,
		governance,
		members: members.results,
		invitations: invitations.results,
		assessments: assessments.results,
		apiKeys: apiKeys.results,
		scimTokens: scimTokens.results,
		sso,
		saml,
		siem,
		scimGroups: scimGroups.results,
		scimGroupMembers: scimGroupMembers.results,
		scimGroupRoleMappings: scimGroupRoleMappings.results,
		contract,
		usageEvents: usageEvents.results,
		auditArchives: archives.results,
		monitoringAssets: monitoringAssets.results,
		monitoringIncidents: monitoringIncidents.results,
		monitoringObservations: monitoringObservations.results,
		aiAssets: aiAssets.results,
		aiSecurityFindings: aiFindings.results,
		aiMcpServers: aiMcpServers.results,
		aiTraces: aiTraces.results,
		aiTraceSteps: aiTraceSteps.results,
		aiInspections: aiInspections.results,
		aiPolicies: aiPolicies.results,
		aiIncidents: aiIncidents.results,
		aiIncidentHistory: aiIncidentHistory.results,
		aiGateway,
		aiEnforcementApprovals: aiApprovals.results
	};
	// Redact credential-like strings again at export time to protect legacy rows
	// written before ingestion paths enforced the current secret-sanitization rules.
	return redactSecrets(data) as typeof data;
}
