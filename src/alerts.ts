import type { Env } from "./types";

export type SecurityAlertSeverity = "warning" | "critical";

export interface SecurityAlertPayload {
	event: string;
	severity: SecurityAlertSeverity;
	summary: string;
	occurredAt: number;
}

export interface SecurityAlertAdapter {
	readonly name: string;
	send(payload: SecurityAlertPayload): Promise<boolean>;
}

export interface AlertDispatchResult {
	alertable: boolean;
	configured: boolean;
	queued: boolean;
	delivered: boolean | null;
}

/**
 * Fixed allowlist of application security events that may produce alerts.
 * Summaries are static text. Request data, account identities, organization
 * identifiers, IP addresses, tokens, and metadata are never placed in alerts.
 */
const ALERT_EVENTS: Record<string, { severity: SecurityAlertSeverity; summary: string }> = {
	"auth.login_failed": {
		severity: "warning",
		summary: "A login attempt failed for an existing account."
	},
	"auth.password_reset": {
		severity: "warning",
		summary: "An account password was reset."
	},
	"auth.password_changed": {
		severity: "warning",
		summary: "An account password was changed."
	},
	"auth.mfa_failed": {
		severity: "warning",
		summary: "A multi-factor authentication attempt failed."
	},
	"mfa.disabled": {
		severity: "warning",
		summary: "Multi-factor authentication was disabled."
	},
	"organization.ownership_transferred": {
		severity: "warning",
		summary: "Organization ownership was transferred."
	},
	"organization.deleted": {
		severity: "critical",
		summary: "An organization was deleted."
	},
	"account.deleted": {
		severity: "critical",
		summary: "A user account was deleted."
	},
	"monitoring.incident_opened": {
		severity: "warning",
		summary: "A monitoring incident was opened."
	},
	"ai.incident_opened": {
		severity: "warning",
		summary: "An AI security incident was opened."
	},
	"ai.trace_high_risk": {
		severity: "critical",
		summary: "A high-risk AI agent workflow was observed."
	},
	"ai.inspection_flagged": {
		severity: "warning",
		summary: "An AI prompt, response, or tool call was flagged by inspection."
	},
	"ai.enforcement_applied": {
		severity: "critical",
		summary: "An AI security gateway enforcement action was recorded."
	},
	"ai.shadow_ai_detected": {
		severity: "warning",
		summary: "Unapproved shadow AI usage was detected."
	}
};

export function isAlertableEvent(eventType: string): boolean {
	return Object.prototype.hasOwnProperty.call(ALERT_EVENTS, eventType);
}

export function buildSecurityAlert(eventType: string, occurredAt = Math.floor(Date.now() / 1000)): SecurityAlertPayload | null {
	if (!isAlertableEvent(eventType)) return null;
	const definition = ALERT_EVENTS[eventType];
	return {
		event: eventType,
		severity: definition.severity,
		summary: definition.summary,
		occurredAt
	};
}

/**
 * Validates a provider-neutral webhook destination. HTTPS is required except
 * for loopback development addresses. Credentials and fragments are rejected.
 */
export function configuredAlertWebhook(value: unknown): string | null {
	if (typeof value !== "string") return null;
	const trimmed = value.trim();
	if (!trimmed || trimmed.length > 2048) return null;
	try {
		const url = new URL(trimmed);
		if (url.username || url.password || url.hash) return null;
		if (url.protocol !== "https:" && url.protocol !== "http:") return null;
		if (url.protocol === "http:") {
			const loopback = url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]";
			if (!loopback) return null;
		}
		return url.toString();
	} catch {
		return null;
	}
}

export function createAlertAdapter(
	env: Pick<Env, "SECURITY_ALERT_WEBHOOK_URL" | "SECURITY_ALERT_WEBHOOK_TOKEN">
): SecurityAlertAdapter | null {
	const url = configuredAlertWebhook(env.SECURITY_ALERT_WEBHOOK_URL);
	if (!url) return null;
	const token = typeof env.SECURITY_ALERT_WEBHOOK_TOKEN === "string" && env.SECURITY_ALERT_WEBHOOK_TOKEN.trim()
		? env.SECURITY_ALERT_WEBHOOK_TOKEN.trim()
		: null;
	return {
		name: "webhook",
		async send(payload: SecurityAlertPayload): Promise<boolean> {
			const headers: Record<string, string> = { "Content-Type": "application/json" };
			if (token) headers.Authorization = `Bearer ${token}`;
			const controller = new AbortController();
			const timeout = setTimeout(() => controller.abort(), 5000);
			try {
				const response = await fetch(url, {
					method: "POST",
					headers,
					body: JSON.stringify(payload),
					redirect: "error",
					signal: controller.signal
				});
				return response.ok;
			} catch {
				return false;
			} finally {
				clearTimeout(timeout);
			}
		}
	};
}

/**
 * Sends a sanitized security alert only when an allowlisted event occurs and a
 * provider adapter is configured. Without a provider the alert is recorded as
 * skipped; it is never reported as delivered.
 */
export async function dispatchSecurityAlert(
	env: Env,
	context: ExecutionContext | undefined,
	eventType: string
): Promise<AlertDispatchResult> {
	const payload = buildSecurityAlert(eventType);
	if (!payload) return { alertable: false, configured: false, queued: false, delivered: null };
	const adapter = createAlertAdapter(env);
	if (!adapter) {
		const reason = env.SECURITY_ALERT_WEBHOOK_URL ? "invalid_provider_configuration" : "provider_not_configured";
		console.info(JSON.stringify({ event: "security_alert_skipped", reason, alertEvent: payload.event }));
		return { alertable: true, configured: false, queued: false, delivered: false };
	}
	const delivery = adapter.send(payload)
		.then(ok => {
			if (!ok) console.error(JSON.stringify({ event: "security_alert_delivery_failed", alertEvent: payload.event }));
			return ok;
		})
		.catch(error => {
			console.error(JSON.stringify({
				event: "security_alert_delivery_failed",
				alertEvent: payload.event,
				errorName: error instanceof Error ? error.name : "UnknownError"
			}));
			return false;
		});
	if (context) {
		context.waitUntil(delivery.then(() => undefined));
		return { alertable: true, configured: true, queued: true, delivered: null };
	}
	const delivered = await delivery;
	return { alertable: true, configured: true, queued: false, delivered };
}
