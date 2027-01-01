import type { Env, SessionContext } from "./types";
import { asString, fail, isRecord, json, nowSeconds, readJsonBody, type JsonRecord } from "./http";
import { configuredIssuer } from "./oidc";
import {
	configuredAppOrigin,
	encryptSecret,
	decryptSecret,
	hashPassword,
	randomToken,
	sha256,
	validEncryptionKey,
	validHmacKey,
	validPassword,
	verifyPassword
} from "./security";
import {
	buildOtpAuthUri,
	generateRecoveryCodes,
	generateTotpSecret,
	hashRecoveryCode,
	normalizeRecoveryCode,
	verifyTotp
} from "./mfa";
import { recordAuditEvent } from "./audit";
import { configuredAiGateway } from "./ai";
import { exportOrganizationData, organizationGovernanceSummary, purgeOrganizationData } from "./lifecycle";
import { processSecurityOutbox } from "./outbox";
import { buildSiemEvent, configuredSiemWebhook, deliverSiemWebhook, type SiemConfigRow } from "./siem";

const STEP_UP_SECONDS = 15 * 60;

function stepUpFresh(session: SessionContext): boolean {
	return nowSeconds() - (session.stepUpAt ?? session.createdAt ?? 0) <= STEP_UP_SECONDS;
}

async function confirmPassword(env: Env, userId: string, supplied: unknown): Promise<boolean> {
	const password = typeof supplied === "string" && supplied.length <= 128 ? supplied : "";
	if (!password) return false;
	const row = await env.DB.prepare("SELECT password_hash FROM users WHERE id = ?").bind(userId).first<{ password_hash: string }>();
	return Boolean(row && await verifyPassword(password, row.password_hash));
}

interface UserMfaRow {
	user_id: string;
	secret_encrypted: string | null;
	enabled: number;
	last_used_step: number | null;
}

async function verifySecondFactor(env: Env, userId: string, supplied: unknown): Promise<{ ok: boolean; method?: "totp" | "recovery" }> {
	if (typeof supplied !== "string" || !supplied.trim() || supplied.length > 100) return { ok: false };
	const value = supplied.trim();
	const mfa = await env.DB.prepare("SELECT user_id, secret_encrypted, enabled, last_used_step FROM user_mfa WHERE user_id = ?").bind(userId).first<UserMfaRow>();
	if (mfa?.enabled === 1 && mfa.secret_encrypted && /^\d{6}$/.test(value)) {
		if (!validEncryptionKey(env.CREDENTIAL_ENCRYPTION_KEY)) return { ok: false };
		try {
			const secret = await decryptSecret(mfa.secret_encrypted, env.CREDENTIAL_ENCRYPTION_KEY);
			const result = await verifyTotp(secret, value);
			if (result.valid) {
				const update = await env.DB.prepare(
					"UPDATE user_mfa SET last_used_step = ?, updated_at = ? WHERE user_id = ? AND enabled = 1 AND (last_used_step IS NULL OR last_used_step < ?)"
				).bind(result.step, nowSeconds(), userId, result.step).run();
				return { ok: (update.meta.changes ?? 0) === 1, method: "totp" };
			}
		} catch {
			return { ok: false };
		}
	}
	const normalized = normalizeRecoveryCode(value);
	if (!normalized) return { ok: false };
	const codeHash = await hashRecoveryCode(normalized);
	const recovery = await env.DB.prepare(
		"SELECT id FROM mfa_recovery_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL"
	).bind(userId, codeHash).first<{ id: string }>();
	if (!recovery) return { ok: false };
	const consumed = await env.DB.prepare("UPDATE mfa_recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL").bind(nowSeconds(), recovery.id).run();
	return { ok: (consumed.meta.changes ?? 0) === 1, method: "recovery" };
}

export async function mfaStatus(env: Env, session: SessionContext): Promise<Response> {
	const mfa = await env.DB.prepare("SELECT enabled FROM user_mfa WHERE user_id = ?").bind(session.user.id).first<{ enabled: number }>();
	const remaining = await env.DB.prepare("SELECT COUNT(*) AS count FROM mfa_recovery_codes WHERE user_id = ? AND used_at IS NULL").bind(session.user.id).first<{ count: number }>();
	return json({
		enabled: mfa?.enabled === 1,
		recoveryCodesRemaining: remaining?.count ?? 0,
		stepUpValid: stepUpFresh(session),
		stepUpExpiresAt: (session.stepUpAt ?? session.createdAt ?? 0) + STEP_UP_SECONDS,
		encryptionConfigured: validEncryptionKey(env.CREDENTIAL_ENCRYPTION_KEY)
	});
}

export async function mfaSetup(request: Request, env: Env, session: SessionContext): Promise<Response> {
	if (session.viaApiKey) return fail("API keys cannot manage MFA", 403);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	if (!await confirmPassword(env, session.user.id, input.password)) return fail("Password confirmation failed", 403);
	if (!validEncryptionKey(env.CREDENTIAL_ENCRYPTION_KEY)) return fail("MFA encryption key is not configured", 503);
	const existing = await env.DB.prepare("SELECT enabled FROM user_mfa WHERE user_id = ?").bind(session.user.id).first<{ enabled: number }>();
	if (existing?.enabled === 1) return fail("MFA is already enabled. Disable it before setting up again.", 409);
	const secret = generateTotpSecret();
	const encrypted = await encryptSecret(secret, env.CREDENTIAL_ENCRYPTION_KEY);
	const now = nowSeconds();
	await env.DB.prepare(
		"INSERT INTO user_mfa (user_id, secret_encrypted, enabled, last_used_step, created_at, updated_at) VALUES (?, ?, 0, NULL, ?, ?) " +
		"ON CONFLICT(user_id) DO UPDATE SET secret_encrypted = excluded.secret_encrypted, enabled = 0, last_used_step = NULL, updated_at = excluded.updated_at"
	).bind(session.user.id, encrypted, now, now).run();
	await recordAuditEvent(env, null, session.user.id, "mfa.setup_started");
	return json({
		issuer: "AgentGuard Global",
		account: session.user.email,
		secret,
		otpauthUri: buildOtpAuthUri("AgentGuard Global", session.user.email, secret)
	});
}

export async function mfaConfirm(request: Request, env: Env, session: SessionContext): Promise<Response> {
	if (session.viaApiKey) return fail("API keys cannot manage MFA", 403);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	if (!validEncryptionKey(env.CREDENTIAL_ENCRYPTION_KEY)) return fail("MFA encryption key is not configured", 503);
	const mfa = await env.DB.prepare("SELECT user_id, secret_encrypted, enabled, last_used_step FROM user_mfa WHERE user_id = ?").bind(session.user.id).first<UserMfaRow>();
	if (!mfa?.secret_encrypted || mfa.enabled === 1) return fail("Start MFA setup first", 409);
	const code = typeof input.code === "string" ? input.code.trim() : "";
	let secret: string;
	try {
		secret = await decryptSecret(mfa.secret_encrypted, env.CREDENTIAL_ENCRYPTION_KEY);
	} catch {
		return fail("MFA setup data could not be decrypted", 503);
	}
	const verified = await verifyTotp(secret, code);
	if (!verified.valid) return fail("Invalid authenticator code", 400);
	const recoveryCodes = generateRecoveryCodes(10);
	const now = nowSeconds();
	const statements = [
		env.DB.prepare("UPDATE user_mfa SET enabled = 1, last_used_step = ?, updated_at = ? WHERE user_id = ? AND enabled = 0").bind(verified.step, now, session.user.id),
		env.DB.prepare("DELETE FROM mfa_recovery_codes WHERE user_id = ?").bind(session.user.id)
	];
	for (const recovery of recoveryCodes) {
		statements.push(env.DB.prepare(
			"INSERT INTO mfa_recovery_codes (id, user_id, code_hash, used_at, created_at) VALUES (?, ?, ?, NULL, ?)"
		).bind(crypto.randomUUID(), session.user.id, await hashRecoveryCode(recovery.replace("-", "")), now));
	}
	await env.DB.batch(statements);
	await recordAuditEvent(env, null, session.user.id, "mfa.enabled");
	return json({ enabled: true, recoveryCodes });
}

export async function mfaDisable(request: Request, env: Env, session: SessionContext): Promise<Response> {
	if (session.viaApiKey) return fail("API keys cannot manage MFA", 403);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	if (!await confirmPassword(env, session.user.id, input.password)) return fail("Password confirmation failed", 403);
	const mfa = await env.DB.prepare("SELECT enabled FROM user_mfa WHERE user_id = ?").bind(session.user.id).first<{ enabled: number }>();
	if (mfa?.enabled !== 1) return fail("MFA is not enabled", 400);
	const verified = await verifySecondFactor(env, session.user.id, input.code);
	if (!verified.ok) return fail("Invalid authenticator or recovery code", 400);
	await env.DB.batch([
		env.DB.prepare("DELETE FROM user_mfa WHERE user_id = ?").bind(session.user.id),
		env.DB.prepare("DELETE FROM mfa_recovery_codes WHERE user_id = ?").bind(session.user.id),
		env.DB.prepare("DELETE FROM mfa_challenges WHERE user_id = ?").bind(session.user.id)
	]);
	await recordAuditEvent(env, null, session.user.id, "mfa.disabled");
	return json({ ok: true, enabled: false });
}

export async function mfaRegenerateRecoveryCodes(request: Request, env: Env, session: SessionContext): Promise<Response> {
	if (session.viaApiKey) return fail("API keys cannot manage MFA", 403);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	if (!await confirmPassword(env, session.user.id, input.password)) return fail("Password confirmation failed", 403);
	const verified = await verifySecondFactor(env, session.user.id, input.code);
	if (!verified.ok) return fail("Invalid authenticator or recovery code", 400);
	const recoveryCodes = generateRecoveryCodes(10);
	const now = nowSeconds();
	const statements = [env.DB.prepare("DELETE FROM mfa_recovery_codes WHERE user_id = ?").bind(session.user.id)];
	for (const recovery of recoveryCodes) {
		statements.push(env.DB.prepare(
			"INSERT INTO mfa_recovery_codes (id, user_id, code_hash, used_at, created_at) VALUES (?, ?, ?, NULL, ?)"
		).bind(crypto.randomUUID(), session.user.id, await hashRecoveryCode(recovery.replace("-", "")), now));
	}
	await env.DB.batch(statements);
	await recordAuditEvent(env, null, session.user.id, "mfa.recovery_codes_regenerated");
	return json({ recoveryCodes });
}

export async function stepUp(request: Request, env: Env, session: SessionContext): Promise<Response> {
	if (session.viaApiKey) return fail("API keys cannot perform step-up", 403);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	if (!await confirmPassword(env, session.user.id, input.password)) return fail("Password confirmation failed", 403);
	const mfa = await env.DB.prepare("SELECT enabled FROM user_mfa WHERE user_id = ?").bind(session.user.id).first<{ enabled: number }>();
	if (mfa?.enabled === 1) {
		const verified = await verifySecondFactor(env, session.user.id, input.code);
		if (!verified.ok) return fail("Invalid authenticator or recovery code", 400);
	}
	const now = nowSeconds();
	await env.DB.prepare("UPDATE sessions SET step_up_at = ? WHERE id = ?").bind(now, session.sessionId).run();
	await recordAuditEvent(env, null, session.user.id, "auth.step_up");
	return json({ ok: true, stepUpExpiresAt: now + STEP_UP_SECONDS });
}

export async function listAccountSessions(env: Env, session: SessionContext): Promise<Response> {
	const rows = await env.DB.prepare(
		"SELECT id, created_at, expires_at, step_up_at FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC LIMIT 100"
	).bind(session.user.id, nowSeconds()).all<{ id: string; created_at: number; expires_at: number; step_up_at: number | null }>();
	return json({
		sessions: rows.results.map(row => ({
			id: row.id,
			created_at: row.created_at,
			expires_at: row.expires_at,
			current: row.id === session.sessionId
		}))
	});
}

export async function revokeOtherSessions(request: Request, env: Env, session: SessionContext): Promise<Response> {
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	if (input.confirm !== true) return fail("Confirmation is required", 400);
	const result = await env.DB.prepare("DELETE FROM sessions WHERE user_id = ? AND id != ?").bind(session.user.id, session.sessionId).run();
	await recordAuditEvent(env, null, session.user.id, "account.other_sessions_revoked", { count: result.meta.changes ?? 0 });
	return json({ ok: true, revoked: result.meta.changes ?? 0 });
}

export async function revokeAccountSession(request: Request, env: Env, session: SessionContext, sessionId: string): Promise<Response> {
	if (!sessionId || sessionId.length > 100) return fail("Session not found", 404);
	if (sessionId === session.sessionId) return fail("Use sign out to end the current session", 400);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	if (input.confirm !== true) return fail("Confirmation is required", 400);
	const result = await env.DB.prepare("DELETE FROM sessions WHERE id = ? AND user_id = ?").bind(sessionId, session.user.id).run();
	if ((result.meta.changes ?? 0) !== 1) return fail("Session not found", 404);
	await recordAuditEvent(env, null, session.user.id, "account.session_revoked");
	return json({ ok: true });
}

export async function changePassword(request: Request, env: Env, session: SessionContext): Promise<Response> {
	if (session.viaApiKey) return fail("API keys cannot change passwords", 403);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	if (!await confirmPassword(env, session.user.id, input.currentPassword)) return fail("Current password confirmation failed", 403);
	if (!validPassword(input.newPassword)) return fail("Enter a new password of at least 12 characters", 400);
	if (input.currentPassword === input.newPassword) return fail("The new password must differ from the current password", 400);
	const hash = await hashPassword(input.newPassword);
	const now = nowSeconds();
	await env.DB.batch([
		env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ?").bind(hash, session.user.id),
		env.DB.prepare("DELETE FROM sessions WHERE user_id = ? AND id != ?").bind(session.user.id, session.sessionId),
		env.DB.prepare("UPDATE sessions SET step_up_at = ? WHERE id = ?").bind(now, session.sessionId),
		env.DB.prepare("UPDATE password_resets SET used_at = ? WHERE user_id = ? AND used_at IS NULL").bind(now, session.user.id)
	]);
	await recordAuditEvent(env, null, session.user.id, "auth.password_changed");
	return json({ ok: true });
}

interface SsoConfigRow {
	organization_id: string;
	provider_name: string;
	issuer: string;
	client_id: string;
	client_secret_encrypted: string;
	scopes: string;
	enabled: number;
	auto_provision: number;
	default_role: string;
	created_by: string | null;
	created_at: number;
	updated_at: number;
}

function publicSsoConfig(row: SsoConfigRow | null) {
	if (!row) return { configured: false, config: null, callbackPath: "/api/auth/sso/callback" };
	return {
		configured: true,
		callbackPath: "/api/auth/sso/callback",
		config: {
			providerName: row.provider_name,
			issuer: row.issuer,
			clientId: row.client_id,
			scopes: row.scopes,
			enabled: row.enabled === 1,
			autoProvision: row.auto_provision === 1,
			defaultRole: row.default_role,
			hasClientSecret: Boolean(row.client_secret_encrypted),
			created_at: row.created_at,
			updated_at: row.updated_at
		}
	};
}

async function loadSsoRow(env: Env, orgId: string): Promise<SsoConfigRow | null> {
	return env.DB.prepare(
		"SELECT organization_id, provider_name, issuer, client_id, client_secret_encrypted, scopes, enabled, auto_provision, default_role, created_by, created_at, updated_at FROM organization_sso_configs WHERE organization_id = ?"
	).bind(orgId).first<SsoConfigRow>();
}

export async function ssoStatus(env: Env, orgId: string): Promise<Response> {
	return json(publicSsoConfig(await loadSsoRow(env, orgId)));
}

export async function configureSso(request: Request, env: Env, orgId: string, session: SessionContext): Promise<Response> {
	if (session.viaApiKey) return fail("API keys cannot configure SSO", 403);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	const providerName = asString(input.providerName, 100);
	const issuer = configuredIssuer(input.issuer);
	const clientId = asString(input.clientId, 300);
	const scopes = input.scopes === undefined ? "openid profile email" : asString(input.scopes, 300);
	if (!providerName || !issuer || !clientId || !scopes) return fail("A provider name, valid HTTPS issuer, client ID, and scopes are required", 400);
	if (!validEncryptionKey(env.CREDENTIAL_ENCRYPTION_KEY)) return fail("Credential encryption key is not configured", 503);
	const existing = await loadSsoRow(env, orgId);
	const suppliedSecret = typeof input.clientSecret === "string" ? input.clientSecret.trim() : "";
	if (suppliedSecret.length > 1000) return fail("Client secret is too long", 400);
	if (!existing && !suppliedSecret) return fail("Client secret is required", 400);
	const secretEncrypted = suppliedSecret
		? await encryptSecret(suppliedSecret, env.CREDENTIAL_ENCRYPTION_KEY)
		: existing!.client_secret_encrypted;
	const enabled = input.enabled === undefined ? true : input.enabled === true;
	const autoProvision = input.autoProvision === undefined ? true : input.autoProvision === true;
	const defaultRole = input.defaultRole === undefined ? "viewer" : input.defaultRole;
	if (defaultRole !== "viewer" && defaultRole !== "analyst") return fail("defaultRole must be viewer or analyst", 400);
	const now = nowSeconds();
	await env.DB.prepare(
		"INSERT INTO organization_sso_configs (organization_id, provider_name, issuer, client_id, client_secret_encrypted, scopes, enabled, auto_provision, default_role, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) " +
		"ON CONFLICT(organization_id) DO UPDATE SET provider_name = excluded.provider_name, issuer = excluded.issuer, client_id = excluded.client_id, client_secret_encrypted = excluded.client_secret_encrypted, scopes = excluded.scopes, enabled = excluded.enabled, auto_provision = excluded.auto_provision, default_role = excluded.default_role, updated_at = excluded.updated_at"
	).bind(orgId, providerName, issuer, clientId, secretEncrypted, scopes, enabled ? 1 : 0, autoProvision ? 1 : 0, defaultRole, session.user.id, now, now).run();
	await recordAuditEvent(env, orgId, session.user.id, "sso.configured", { enabled, auto_provision: autoProvision, default_role: defaultRole });
	return json(publicSsoConfig(await loadSsoRow(env, orgId)));
}

export async function disableSso(request: Request, env: Env, orgId: string, session: SessionContext): Promise<Response> {
	if (session.viaApiKey) return fail("API keys cannot configure SSO", 403);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	if (input.confirm !== true) return fail("Confirmation is required", 400);
	await env.DB.batch([
		env.DB.prepare("DELETE FROM organization_sso_configs WHERE organization_id = ?").bind(orgId),
		env.DB.prepare("DELETE FROM oidc_login_states WHERE organization_id = ?").bind(orgId)
	]);
	await recordAuditEvent(env, orgId, session.user.id, "sso.disabled");
	return json({ ok: true });
}

async function loadSiemRow(env: Env, orgId: string): Promise<SiemConfigRow | null> {
	return env.DB.prepare(
		"SELECT organization_id, url, signing_secret_encrypted, enabled, subscribed_events_json, created_by, created_at, updated_at, last_delivery_at, last_status FROM organization_siem_webhooks WHERE organization_id = ?"
	).bind(orgId).first<SiemConfigRow>();
}

function publicSiem(row: SiemConfigRow | null) {
	return {
		configured: Boolean(row),
		siem: row ? {
			url: row.url,
			enabled: row.enabled === 1,
			subscribedEvents: JSON.parse(row.subscribed_events_json || '["*"]'),
			hasSigningSecret: Boolean(row.signing_secret_encrypted),
			created_at: row.created_at,
			updated_at: row.updated_at,
			last_delivery_at: row.last_delivery_at,
			last_status: row.last_status
		} : null
	};
}

export async function siemStatus(env: Env, orgId: string): Promise<Response> {
	return json(publicSiem(await loadSiemRow(env, orgId)));
}

export async function configureSiem(request: Request, env: Env, orgId: string, session: SessionContext): Promise<Response> {
	if (session.viaApiKey) return fail("API keys cannot configure SIEM", 403);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	const url = configuredSiemWebhook(input.url);
	if (!url) return fail("Enter an HTTPS SIEM webhook URL without credentials, query, fragment, loopback, or private addresses", 400);
	if (!validEncryptionKey(env.CREDENTIAL_ENCRYPTION_KEY)) return fail("Credential encryption key is not configured", 503);
	const existing = await loadSiemRow(env, orgId);
	const suppliedSecret = typeof input.secret === "string" ? input.secret.trim() : "";
	if (suppliedSecret && (suppliedSecret.length < 16 || suppliedSecret.length > 500)) return fail("Signing secret must be 16 to 500 characters", 400);
	if (!existing && !suppliedSecret) return fail("A signing secret is required", 400);
	const subscribed = input.subscribedEvents === undefined ? ["*"] : input.subscribedEvents;
	if (!Array.isArray(subscribed) || subscribed.length < 1 || subscribed.length > 50 || !subscribed.every(item => typeof item === "string" && /^[a-z0-9_.*]{1,100}$/.test(item))) {
		return fail("subscribedEvents must contain 1 to 50 event names or *", 400);
	}
	const enabled = input.enabled === undefined ? true : input.enabled === true;
	const secretEncrypted = suppliedSecret ? await encryptSecret(suppliedSecret, env.CREDENTIAL_ENCRYPTION_KEY) : existing!.signing_secret_encrypted;
	const now = nowSeconds();
	await env.DB.prepare(
		"INSERT INTO organization_siem_webhooks (organization_id, url, signing_secret_encrypted, enabled, subscribed_events_json, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) " +
		"ON CONFLICT(organization_id) DO UPDATE SET url = excluded.url, signing_secret_encrypted = excluded.signing_secret_encrypted, enabled = excluded.enabled, subscribed_events_json = excluded.subscribed_events_json, updated_at = excluded.updated_at"
	).bind(orgId, url, secretEncrypted, enabled ? 1 : 0, JSON.stringify(subscribed), session.user.id, now, now).run();
	await recordAuditEvent(env, orgId, session.user.id, "siem.configured", { enabled, subscribed_events: subscribed.length });
	return json(publicSiem(await loadSiemRow(env, orgId)));
}

export async function removeSiem(request: Request, env: Env, orgId: string, session: SessionContext): Promise<Response> {
	if (session.viaApiKey) return fail("API keys cannot configure SIEM", 403);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	if (input.confirm !== true) return fail("Confirmation is required", 400);
	await env.DB.prepare("DELETE FROM organization_siem_webhooks WHERE organization_id = ?").bind(orgId).run();
	await recordAuditEvent(env, orgId, session.user.id, "siem.removed");
	return json({ ok: true });
}

export async function testSiem(env: Env, orgId: string, session: SessionContext): Promise<Response> {
	const row = await loadSiemRow(env, orgId);
	if (!row) return fail("SIEM webhook is not configured", 409);
	const now = nowSeconds();
	const result = await deliverSiemWebhook(env, row, buildSiemEvent({
		id: `siem-test-${crypto.randomUUID()}`,
		organization_id: orgId,
		event_type: "security.siem_test",
		created_at: now
	}));
	await env.DB.prepare(
		"UPDATE organization_siem_webhooks SET last_delivery_at = CASE WHEN ? = 1 THEN ? ELSE last_delivery_at END, last_status = ? WHERE organization_id = ?"
	).bind(result.ok ? 1 : 0, now, result.ok ? `delivered_${result.status ?? 200}` : `failed:${result.errorCode ?? "delivery_failed"}`, orgId).run();
	await recordAuditEvent(env, orgId, session.user.id, "siem.tested", { delivered: result.ok, status: result.status });
	return json({ delivered: result.ok, status: result.status, errorCode: result.errorCode });
}

export async function securityStatus(env: Env, orgId: string, session: SessionContext): Promise<Response> {
	const summary = await organizationGovernanceSummary(env, orgId);
	if (!summary) return fail("Organization not found", 404);
	const mfa = await env.DB.prepare("SELECT enabled FROM user_mfa WHERE user_id = ?").bind(session.user.id).first<{ enabled: number }>();
	const outboxCounts = await env.DB.prepare(
		"SELECT status, COUNT(*) AS count FROM security_event_outbox WHERE organization_id = ? GROUP BY status"
	).bind(orgId).all<{ status: string; count: number }>();
	const counts = Object.fromEntries(outboxCounts.results.map(row => [row.status, row.count]));
	const sso = await loadSsoRow(env, orgId);
	const siem = await loadSiemRow(env, orgId);
	const gateway = configuredAiGateway(env);
	const monitoring = await env.DB.prepare(
		"SELECT (SELECT COUNT(*) FROM monitoring_assets WHERE organization_id = ?) AS assets, " +
		"(SELECT COUNT(*) FROM monitoring_incidents WHERE organization_id = ? AND status IN ('open', 'acknowledged')) AS active_incidents, " +
		"(SELECT COUNT(*) FROM monitoring_observations WHERE organization_id = ?) AS observations"
	).bind(orgId, orgId, orgId).first<{ assets: number; active_incidents: number; observations: number }>();
	return json({
		mfa: { userEnabled: mfa?.enabled === 1, stepUpValid: stepUpFresh(session) },
		encryptionConfigured: validEncryptionKey(env.CREDENTIAL_ENCRYPTION_KEY),
		archiveSigningConfigured: validHmacKey(env.AUDIT_ARCHIVE_HMAC_KEY),
		ai: { provider: gateway ? "ai_gateway" : "workers_ai", gatewayConfigured: Boolean(gateway) },
		sso: { configured: Boolean(sso), enabled: sso?.enabled === 1, providerName: sso?.provider_name ?? null },
		scim: { activeTokens: summary.counts.activeScimTokens },
		apiKeys: { active: summary.counts.activeApiKeys },
		siem: {
			configured: Boolean(siem),
			enabled: siem?.enabled === 1,
			lastStatus: siem?.last_status ?? null,
			lastDeliveryAt: siem?.last_delivery_at ?? null
		},
		outbox: {
			pending: counts.pending ?? 0,
			delivered: counts.delivered ?? 0,
			skipped: counts.skipped ?? 0,
			deadLetter: counts.dead_letter ?? 0
		},
		monitoring: {
			assets: monitoring?.assets ?? 0,
			activeIncidents: monitoring?.active_incidents ?? 0,
			observations: monitoring?.observations ?? 0,
			retentionDays: summary.organization.effective_monitoring_retention_days
		},
		retention: {
			assessmentDays: summary.organization.assessment_retention_days,
			chatDays: summary.organization.effective_chat_retention_days,
			monitoringDays: summary.organization.effective_monitoring_retention_days
		},
		scheduledMaintenance: true
	});
}

export async function outboxList(request: Request, env: Env, orgId: string): Promise<Response> {
	const url = new URL(request.url);
	const status = url.searchParams.get("status");
	const allowed = ["pending", "delivered", "dead_letter", "skipped"];
	if (status && !allowed.includes(status)) return fail("Invalid outbox status filter", 400);
	const rows = status
		? await env.DB.prepare(
			"SELECT id, organization_id, event_type, created_at, available_at, attempts, max_attempts, status, last_error, delivered_at, delivery_note FROM security_event_outbox WHERE organization_id = ? AND status = ? ORDER BY created_at DESC LIMIT 100"
		).bind(orgId, status).all()
		: await env.DB.prepare(
			"SELECT id, organization_id, event_type, created_at, available_at, attempts, max_attempts, status, last_error, delivered_at, delivery_note FROM security_event_outbox WHERE organization_id = ? ORDER BY created_at DESC LIMIT 100"
		).bind(orgId).all();
	const counts = await env.DB.prepare(
		"SELECT status, COUNT(*) AS count FROM security_event_outbox WHERE organization_id = ? GROUP BY status"
	).bind(orgId).all<{ status: string; count: number }>();
	return json({
		events: rows.results,
		counts: Object.fromEntries(counts.results.map(row => [row.status, row.count])),
		siemConfigured: Boolean(await loadSiemRow(env, orgId))
	});
}

export async function outboxProcess(env: Env, orgId: string, session: SessionContext): Promise<Response> {
	await recordAuditEvent(env, orgId, session.user.id, "outbox.process_requested", {}, { queueOutbox: false });
	const summary = await processSecurityOutbox(env, { limit: 50, organizationId: orgId });
	return json({ ok: true, ...summary });
}

export async function outboxRetry(request: Request, env: Env, orgId: string, eventId: string, session: SessionContext): Promise<Response> {
	if (!eventId || eventId.length > 100) return fail("Outbox event not found", 404);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	if (input.confirm !== true) return fail("Confirmation is required", 400);
	const now = nowSeconds();
	const result = await env.DB.prepare(
		"UPDATE security_event_outbox SET status = 'pending', attempts = 0, available_at = ?, locked_until = NULL, last_error = NULL, delivered_at = NULL, delivery_note = NULL WHERE id = ? AND organization_id = ? AND status IN ('dead_letter', 'skipped')"
	).bind(now, eventId, orgId).run();
	if ((result.meta.changes ?? 0) !== 1) return fail("Outbox event not found or not retryable", 404);
	await recordAuditEvent(env, orgId, session.user.id, "outbox.retried", { outbox_id: eventId }, { queueOutbox: false });
	return json({ ok: true });
}

export async function outboxDiscard(request: Request, env: Env, orgId: string, eventId: string, session: SessionContext): Promise<Response> {
	if (!eventId || eventId.length > 100) return fail("Outbox event not found", 404);
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	if (input.confirm !== true) return fail("Confirmation is required", 400);
	const result = await env.DB.prepare(
		"DELETE FROM security_event_outbox WHERE id = ? AND organization_id = ? AND status IN ('dead_letter', 'skipped')"
	).bind(eventId, orgId).run();
	if ((result.meta.changes ?? 0) !== 1) return fail("Outbox event not found or not discardable", 404);
	await recordAuditEvent(env, orgId, session.user.id, "outbox.discarded", { outbox_id: eventId }, { queueOutbox: false });
	return json({ ok: true });
}

export async function governanceSummary(env: Env, orgId: string): Promise<Response> {
	const summary = await organizationGovernanceSummary(env, orgId);
	return summary ? json(summary) : fail("Organization not found", 404);
}

export async function governancePurge(request: Request, env: Env, orgId: string, session: SessionContext): Promise<Response> {
	const input = await readJsonBody(request);
	if (input instanceof Response) return input;
	if (input.confirm !== true) return fail("Confirmation is required", 400);
	const summary = await purgeOrganizationData(env, orgId, session.user.id);
	return summary ? json({ ok: true, ...summary }) : fail("Organization not found", 404);
}

export async function governanceExport(env: Env, orgId: string, session: SessionContext): Promise<Response> {
	const data = await exportOrganizationData(env, orgId);
	if (!data) return fail("Organization not found", 404);
	await recordAuditEvent(env, orgId, session.user.id, "organization.exported", {});
	return json(data);
}

export function ssoCallbackUrl(request: Request, env: Env): string | null {
	const origin = configuredAppOrigin(env.APP_ORIGIN);
	return origin ? `${origin}/api/auth/sso/callback` : null;
}
