import { hmacSha256Base64Url, sha256, validHmacKey, verifyHmacSignature } from "./security";

export interface AuditArchiveEntry {
	id: string;
	actor_user_id: string | null;
	event_type: string;
	metadata_json: string;
	created_at: number;
}

export interface AuditArchiveDigestInput {
	organizationId: string;
	periodStart: number;
	periodEnd: number;
	entries: AuditArchiveEntry[];
}

/**
 * Produces a deterministic SHA-256 digest over the organization-scoped archive
 * window and its ordered audit entries.
 */
export async function computeAuditArchiveDigest(input: AuditArchiveDigestInput): Promise<string> {
	return sha256(JSON.stringify({
		product: "AgentGuard Global",
		organizationId: input.organizationId,
		periodStart: input.periodStart,
		periodEnd: input.periodEnd,
		entries: input.entries
	}));
}

function archiveSignatureInput(input: AuditArchiveDigestInput & { digest: string }): string {
	return JSON.stringify({
		product: "AgentGuard Global",
		organizationId: input.organizationId,
		periodStart: input.periodStart,
		periodEnd: input.periodEnd,
		digest: input.digest,
		eventCount: input.entries.length,
		entries: input.entries
	});
}

export async function computeAuditArchiveHmac(input: AuditArchiveDigestInput & { digest: string }, key: unknown): Promise<string> {
	if (!validHmacKey(key)) throw new Error("Audit archive HMAC key is not configured");
	return hmacSha256Base64Url(String(key).trim(), archiveSignatureInput(input));
}

export async function verifyAuditArchiveHmac(
	input: AuditArchiveDigestInput & { digest: string },
	key: unknown,
	expectedHmac: string | null
): Promise<boolean> {
	if (!expectedHmac || !validHmacKey(key)) return false;
	return verifyHmacSignature(String(key).trim(), archiveSignatureInput(input), expectedHmac, "base64url");
}

function isAuditArchiveEntry(value: unknown): value is AuditArchiveEntry {
	if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
	const record = value as Record<string, unknown>;
	return typeof record.id === "string" &&
		(record.actor_user_id === null || typeof record.actor_user_id === "string") &&
		typeof record.event_type === "string" &&
		typeof record.metadata_json === "string" &&
		typeof record.created_at === "number" &&
		Number.isFinite(record.created_at);
}

export function parseAuditArchiveEntries(entriesJson: string): AuditArchiveEntry[] | null {
	try {
		const parsed: unknown = JSON.parse(entriesJson);
		if (!Array.isArray(parsed) || !parsed.every(isAuditArchiveEntry)) return null;
		return parsed;
	} catch {
		return null;
	}
}

export async function verifyAuditArchive(
	organizationId: string,
	periodStart: number,
	periodEnd: number,
	entriesJson: string,
	expectedDigest: string
): Promise<{ entries: AuditArchiveEntry[]; verified: boolean } | null> {
	const entries = parseAuditArchiveEntries(entriesJson);
	if (!entries) return null;
	const digest = await computeAuditArchiveDigest({ organizationId, periodStart, periodEnd, entries });
	return { entries, verified: digest === expectedDigest };
}
