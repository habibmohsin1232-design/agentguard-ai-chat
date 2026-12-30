import type { Env } from "./types";
import { nowSeconds } from "./http";
import { shouldQueueSecurityEvent } from "./outbox";

export async function recordAuditEvent(
	env: Env,
	organizationId: string | null,
	actorId: string | null,
	eventType: string,
	metadata: Record<string, unknown> = {},
	options: { createdAt?: number; queueOutbox?: boolean } = {}
): Promise<void> {
	const createdAt = options.createdAt ?? nowSeconds();
	const statements = [
		env.DB.prepare(
			"INSERT INTO audit_logs (id, organization_id, actor_user_id, event_type, metadata_json, created_at) VALUES (?, ?, ?, ?, ?, ?)"
		).bind(crypto.randomUUID(), organizationId, actorId, eventType, JSON.stringify(metadata), createdAt)
	];
	if (options.queueOutbox !== false && shouldQueueSecurityEvent(eventType)) {
		statements.push(
			env.DB.prepare(
				"INSERT INTO security_event_outbox (id, organization_id, actor_user_id, event_type, created_at, available_at, attempts, max_attempts, status) VALUES (?, ?, ?, ?, ?, ?, 0, 5, 'pending')"
			).bind(crypto.randomUUID(), organizationId, actorId, eventType, createdAt, createdAt)
		);
	}
	await env.DB.batch(statements);
}
