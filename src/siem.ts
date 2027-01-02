import type { Env } from "./types";
import { buildSecurityAlert } from "./alerts";
import { decryptSecret, hmacSha256Hex, validEncryptionKey } from "./security";

const PRIVATE_HOST_SUFFIXES = [".localhost", ".local", ".internal", ".home.arpa"];
const SECRET_KEYS = /(secret|token|password|authorization|api[_-]?key|credential|cookie|session)/i;

export type SiemEventSeverity = "info" | "low" | "medium" | "warning" | "high" | "critical";

export interface SiemEventPayload {
	id: string;
	event: string;
	severity: SiemEventSeverity;
	occurredAt: number;
	organizationId: string | null;
}

const SIEM_EVENT_SEVERITIES = new Set<string>(["info", "low", "medium", "warning", "high", "critical"]);

function normalizeSiemSeverity(value: unknown): SiemEventSeverity | null {
	return typeof value === "string" && SIEM_EVENT_SEVERITIES.has(value) ? value as SiemEventSeverity : null;
}

function metadataJsonSeverity(value: string | null | undefined): SiemEventSeverity | null {
	if (!value) return null;
	try {
		const parsed: unknown = JSON.parse(value);
		if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
		return normalizeSiemSeverity((parsed as Record<string, unknown>).severity);
	} catch {
		return null;
	}
}

/**
 * HTTPS-only URL validation for operator-configured SIEM endpoints. Blocks
 * credentials, fragments, loopback, private IP literals, and common internal
 * names. Cloudflare's global_fetch_strictly_public flag provides a second
 * network-level SSRF guard in production.
 */
export function configuredSiemWebhook(value: unknown): string | null {
	if (typeof value !== "string") return null;
	const trimmed = value.trim();
	if (!trimmed || trimmed.length > 2048) return null;
	try {
		const url = new URL(trimmed);
		if (url.username || url.password || url.hash || url.search) return null;
		if (url.protocol !== "https:") return null;
		if (url.port && url.port !== "443") return null;
		const hostname = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
		if (!hostname || hostname === "localhost" || hostname.endsWith(".")) return null;
		if (PRIVATE_HOST_SUFFIXES.some(suffix => hostname === suffix.slice(1) || hostname.endsWith(suffix))) return null;
		if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname)) {
			const octets = hostname.split(".").map(Number);
			if (octets.some(octet => !Number.isInteger(octet) || octet < 0 || octet > 255)) return null;
			const [a, b] = octets;
			if (a === 0 || a === 10 || a === 127 || a >= 224) return null;
			if (a === 169 && b === 254) return null;
			if (a === 172 && b >= 16 && b <= 31) return null;
			if (a === 192 && b === 168) return null;
			if (a === 100 && b >= 64 && b <= 127) return null;
		}
		if (hostname.includes(":")) {
			if (hostname === "::1" || hostname === "::" || /^f[cd]/i.test(hostname) || /^fe[89ab]/i.test(hostname)) return null;
		}
		return url.toString();
	} catch {
		return null;
	}
}

export function redactSecrets(value: unknown): unknown {
	if (Array.isArray(value)) return value.map(redactSecrets);
	if (value && typeof value === "object") {
		const output: Record<string, unknown> = {};
		for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
			output[key] = SECRET_KEYS.test(key) ? "[REDACTED]" : redactSecrets(item);
		}
		return output;
	}
	if (typeof value === "string") {
		return value
			.replace(/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, "[REDACTED]")
			.replace(/\b(agk|ags|agw|agm)_[A-Za-z0-9_-]{8,}\b/g, "[REDACTED]")
			.replace(/\bsk[-_][A-Za-z0-9_-]{12,}/g, "[REDACTED]")
			.replace(/\bgh[pousr]_[A-Za-z0-9]{16,}\b/gi, "[REDACTED]")
			.replace(/\bgithub_pat_[A-Za-z0-9_]{20,}\b/gi, "[REDACTED]")
			.replace(/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED]")
			.replace(/\bAIza[0-9A-Za-z_-]{30,}\b/g, "[REDACTED]")
			.replace(/\bxox[baprs]-[A-Za-z0-9-]{15,}\b/gi, "[REDACTED]")
			.replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "[REDACTED]")
			.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, "Bearer [REDACTED]")
			.replace(/\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|token|secret|credential|authorization|password)\s*[:=]\s*["']?[^\s"',;]{8,}/gi, "[REDACTED]");
	}
	return value;
}

export function buildSiemEvent(row: {
	id: string;
	organization_id: string | null;
	event_type: string;
	created_at: number;
	severity?: string | null;
	metadata?: Record<string, unknown> | null;
	metadata_json?: string | null;
	audit_metadata_json?: string | null;
}): SiemEventPayload {
	const alert = buildSecurityAlert(row.event_type, row.created_at);
	const metadataSeverity = normalizeSiemSeverity(row.severity)
		?? normalizeSiemSeverity(row.metadata?.severity)
		?? metadataJsonSeverity(row.metadata_json)
		?? metadataJsonSeverity(row.audit_metadata_json);
	const severity = metadataSeverity
		?? alert?.severity
		?? (row.event_type.endsWith(".deleted") || row.event_type.includes("failed") ? "warning" : "info");
	return redactSecrets({
		id: row.id,
		event: row.event_type,
		severity,
		occurredAt: row.created_at,
		organizationId: row.organization_id
	}) as SiemEventPayload;
}

export interface SiemConfigRow {
	organization_id: string;
	url: string;
	signing_secret_encrypted: string;
	enabled: number;
	subscribed_events_json: string;
	created_by: string | null;
	created_at: number;
	updated_at: number;
	last_delivery_at: number | null;
	last_status: string | null;
}

export function eventSubscribed(subscribedJson: string, eventType: string): boolean {
	try {
		const parsed: unknown = JSON.parse(subscribedJson);
		if (!Array.isArray(parsed) || !parsed.every(item => typeof item === "string")) return false;
		return parsed.includes("*") || parsed.includes(eventType);
	} catch {
		return false;
	}
}

export async function deliverSiemWebhook(
	env: Pick<Env, "CREDENTIAL_ENCRYPTION_KEY">,
	config: Pick<SiemConfigRow, "url" | "signing_secret_encrypted">,
	payload: SiemEventPayload
): Promise<{ ok: boolean; status: number | null; errorCode: string | null }> {
	const url = configuredSiemWebhook(config.url);
	if (!url) return { ok: false, status: null, errorCode: "invalid_url" };
	if (!validEncryptionKey(env.CREDENTIAL_ENCRYPTION_KEY)) return { ok: false, status: null, errorCode: "encryption_unavailable" };
	let secret: string;
	try {
		secret = await decryptSecret(config.signing_secret_encrypted, env.CREDENTIAL_ENCRYPTION_KEY);
	} catch {
		return { ok: false, status: null, errorCode: "secret_decrypt_failed" };
	}
	const timestamp = String(Math.floor(Date.now() / 1000));
	const body = JSON.stringify(redactSecrets(payload));
	const signature = await hmacSha256Hex(secret, `${timestamp}.${body}`);
	const controller = new AbortController();
	const timeout = setTimeout(() => controller.abort(), 5000);
	try {
		const response = await fetch(url, {
			method: "POST",
			headers: {
				"Content-Type": "application/json",
				"User-Agent": "AgentGuard-Global-SIEM/1.0",
				"X-AgentGuard-Event": payload.event,
				"X-AgentGuard-Timestamp": timestamp,
				"X-AgentGuard-Signature": `sha256=${signature}`,
				"Idempotency-Key": payload.id,
				"X-AgentGuard-Delivery-Id": payload.id
			},
			body,
			redirect: "error",
			signal: controller.signal
		});
		if (!response.ok) return { ok: false, status: response.status, errorCode: `http_${response.status}` };
		return { ok: true, status: response.status, errorCode: null };
	} catch (error) {
		return { ok: false, status: null, errorCode: error instanceof Error && error.name === "AbortError" ? "timeout" : "network_error" };
	} finally {
		clearTimeout(timeout);
	}
}
