import type { Env } from "./types";
import { nowSeconds } from "./http";
import { shouldQueueSecurityEvent } from "./outbox";

export async function recordAuditEvent(
	env: Env,
	organizationId: string | null,
	actorId: string | null,
	eventType: string,
	metadata: Record<string, unknown> = {},
	options: { createdAt?: number; queueOutbox?: boolean; eventId?: string; idempotent?: boolean } = {}
): Promise<void> {
	const createdAt = options.createdAt ?? nowSeconds();
	const eventId = options.eventId ?? crypto.randomUUID();
	const insert = options.idempotent ? "INSERT OR IGNORE" : "INSERT";
	const statements = [
		env.DB.prepare(
			`${insert} INTO audit_logs (id, organization_id, actor_user_id, event_type, metadata_json, created_at) VALUES (?, ?, ?, ?, ?, ?)`
		).bind(eventId, organizationId, actorId, eventType, JSON.stringify(metadata), createdAt)
	];
	if (options.queueOutbox !== false && shouldQueueSecurityEvent(eventType)) {
		statements.push(
			env.DB.prepare(
				"INSERT INTO security_event_outbox (id, organization_id, actor_user_id, event_type, created_at, available_at, attempts, max_attempts, status) VALUES (?, ?, ?, ?, ?, ?, 0, 5, 'pending')"
			).bind(eventId, organizationId, actorId, eventType, createdAt, createdAt)
		);
	}
	await env.DB.batch(statements);
}
