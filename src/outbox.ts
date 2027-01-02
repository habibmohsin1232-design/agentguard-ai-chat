import type { Env } from "./types";
import { nowSeconds } from "./http";
import { buildSiemEvent, deliverSiemWebhook, eventSubscribed, type SiemConfigRow } from "./siem";

export interface OutboxRow {
	id: string;
	organization_id: string | null;
	actor_user_id: string | null;
	event_type: string;
	created_at: number;
	available_at: number;
	attempts: number;
	max_attempts: number;
	status: "pending" | "delivered" | "dead_letter" | "skipped";
	last_error: string | null;
	locked_until: number | null;
	delivered_at: number | null;
	delivery_note: string | null;
	audit_metadata_json?: string | null;
}

export function shouldQueueSecurityEvent(eventType: string): boolean {
	return /^(auth|organization|member|account|api_key|sso|scim|mfa|audit|security|siem|outbox|monitoring|contract|ai)\./.test(eventType);
}

export async function processSecurityOutbox(
	env: Env,
	options: { limit?: number; now?: number; organizationId?: string } = {}
): Promise<{ processed: number; delivered: number; skipped: number; retried: number; deadLettered: number }> {
	const now = options.now ?? nowSeconds();
	const limit = Math.min(Math.max(options.limit ?? 20, 1), 100);
	const leaseSeconds = 90;
	const summary = { processed: 0, delivered: 0, skipped: 0, retried: 0, deadLettered: 0 };
	const organizationClause = options.organizationId ? "AND o.organization_id = ?" : "";
	const bindValues: (number | string)[] = options.organizationId ? [now, now, options.organizationId, limit] : [now, now, limit];
	const rows = await env.DB.prepare(
		"SELECT o.id, o.organization_id, o.actor_user_id, o.event_type, o.created_at, o.available_at, o.attempts, o.max_attempts, o.status, o.last_error, o.locked_until, o.delivered_at, o.delivery_note, a.metadata_json AS audit_metadata_json " +
		"FROM security_event_outbox o LEFT JOIN audit_logs a ON a.id = o.id " +
		`WHERE o.status = 'pending' AND o.available_at <= ? AND (o.locked_until IS NULL OR o.locked_until <= ?) ${organizationClause} ORDER BY o.created_at ASC LIMIT ?`
	).bind(...bindValues).all<OutboxRow>();
	for (const row of rows.results) {
		const leaseToken = crypto.randomUUID();
		const claim = await env.DB.prepare(
			"UPDATE security_event_outbox SET attempts = attempts + 1, locked_until = ?, lease_token = ? WHERE id = ? AND status = 'pending' AND available_at <= ? AND (locked_until IS NULL OR locked_until <= ?)"
		).bind(now + leaseSeconds, leaseToken, row.id, now, now).run();
		if ((claim.meta.changes ?? 0) !== 1) continue;
		summary.processed++;
		const attempts = row.attempts + 1;
		const siem = row.organization_id
			? await env.DB.prepare(
				"SELECT organization_id, url, signing_secret_encrypted, enabled, subscribed_events_json, created_by, created_at, updated_at, last_delivery_at, last_status FROM organization_siem_webhooks WHERE organization_id = ?"
			).bind(row.organization_id).first<SiemConfigRow>()
			: null;
		if (!siem || !siem.enabled) {
			const done = await env.DB.prepare(
				"UPDATE security_event_outbox SET status = 'skipped', delivery_note = ?, locked_until = NULL, lease_token = NULL, last_error = NULL WHERE id = ? AND status = 'pending' AND lease_token = ?"
			).bind("siem_not_configured", row.id, leaseToken).run();
			if ((done.meta.changes ?? 0) === 1) summary.skipped++;
			continue;
		}
		if (!eventSubscribed(siem.subscribed_events_json, row.event_type)) {
			const done = await env.DB.prepare(
				"UPDATE security_event_outbox SET status = 'skipped', delivery_note = ?, locked_until = NULL, lease_token = NULL, last_error = NULL WHERE id = ? AND status = 'pending' AND lease_token = ?"
			).bind("event_not_subscribed", row.id, leaseToken).run();
			if ((done.meta.changes ?? 0) === 1) summary.skipped++;
			continue;
		}
		const delivery = await deliverSiemWebhook(env, siem, buildSiemEvent(row));
		if (delivery.ok) {
			const done = await env.DB.prepare(
				"UPDATE security_event_outbox SET status = 'delivered', delivered_at = ?, delivery_note = ?, locked_until = NULL, lease_token = NULL, last_error = NULL WHERE id = ? AND status = 'pending' AND lease_token = ?"
			).bind(now, `http_${delivery.status ?? 200}`, row.id, leaseToken).run();
			if ((done.meta.changes ?? 0) !== 1) continue;
			if (row.organization_id) {
				await env.DB.prepare("UPDATE organization_siem_webhooks SET last_delivery_at = ?, last_status = ? WHERE organization_id = ?")
					.bind(now, `delivered_${delivery.status ?? 200}`, row.organization_id).run();
			}
			summary.delivered++;
			continue;
		}
		if (attempts >= row.max_attempts) {
			const done = await env.DB.prepare(
				"UPDATE security_event_outbox SET status = 'dead_letter', last_error = ?, delivery_note = ?, locked_until = NULL, lease_token = NULL WHERE id = ? AND status = 'pending' AND lease_token = ?"
			).bind(delivery.errorCode ?? "delivery_failed", `attempts_${attempts}`, row.id, leaseToken).run();
			if ((done.meta.changes ?? 0) !== 1) continue;
			if (row.organization_id) {
				await env.DB.prepare("UPDATE organization_siem_webhooks SET last_status = ? WHERE organization_id = ?")
					.bind(`dead_letter:${delivery.errorCode ?? "delivery_failed"}`, row.organization_id).run();
			}
			summary.deadLettered++;
		} else {
			const delay = Math.min(3600, 30 * 2 ** (attempts - 1));
			const done = await env.DB.prepare(
				"UPDATE security_event_outbox SET available_at = ?, last_error = ?, delivery_note = ?, locked_until = NULL, lease_token = NULL WHERE id = ? AND status = 'pending' AND lease_token = ?"
			).bind(now + delay, delivery.errorCode ?? "delivery_failed", `retry_${attempts}`, row.id, leaseToken).run();
			if ((done.meta.changes ?? 0) === 1) summary.retried++;
		}
	}
	return summary;
}
