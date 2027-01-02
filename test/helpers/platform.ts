import type { Env, Role } from "../../src/types";
import { hashPassword, sha256 } from "../../src/security";
import { LocalD1 } from "./d1";

export const APP_ORIGIN = "https://agentguard.test";
export const SESSION_COOKIE = "__Host-agentguard_session";
export const SESSION_TOKEN = "test-session-token";
export const CSRF_TOKEN = "test-csrf-token";
export const DEFAULT_PASSWORD = "known-password-123456";
// Synthetic values for tests only. Never use these in a real deployment.
export const TEST_CREDENTIAL_ENCRYPTION_KEY = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY";
export const TEST_AUDIT_ARCHIVE_HMAC_KEY = "test-only-audit-archive-hmac-key-not-for-production-2026";

const passwordHashCache = new Map<string, string>();

async function cachedPasswordHash(password: string): Promise<string> {
	const existing = passwordHashCache.get(password);
	if (existing) return existing;
	const hash = await hashPassword(password);
	passwordHashCache.set(password, hash);
	return hash;
}

export async function seedUser(
	db: LocalD1,
	options: { id?: string; email: string; name?: string; password?: string; passwordHash?: string }
) {
	const id = options.id ?? crypto.randomUUID();
	const passwordHash = options.passwordHash ?? await cachedPasswordHash(options.password ?? DEFAULT_PASSWORD);
	const createdAt = Math.floor(Date.now() / 1000);
	db.execute(
		"INSERT INTO users (id, email, display_name, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
		id,
		options.email.toLowerCase(),
		options.name ?? "Test User",
		passwordHash,
		createdAt
	);
	return { id, email: options.email.toLowerCase(), name: options.name ?? "Test User", passwordHash };
}

export function seedOrganization(
	db: LocalD1,
	options: { id?: string; name?: string; retentionDays?: number }
) {
	const id = options.id ?? crypto.randomUUID();
	const name = options.name ?? "Test Organization";
	const createdAt = Math.floor(Date.now() / 1000);
	if (options.retentionDays === undefined) {
		db.execute("INSERT INTO organizations (id, name, created_at) VALUES (?, ?, ?)", id, name, createdAt);
	} else {
		db.execute(
			"INSERT INTO organizations (id, name, created_at, assessment_retention_days) VALUES (?, ?, ?, ?)",
			id,
			name,
			createdAt,
			options.retentionDays
		);
	}
	return { id, name };
}

export function seedMembership(db: LocalD1, organizationId: string, userId: string, role: Role) {
	db.execute(
		"INSERT INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)",
		organizationId,
		userId,
		role,
		Math.floor(Date.now() / 1000)
	);
}

export async function seedSession(
	db: LocalD1,
	options: { userId: string; organizationId?: string | null; token?: string; csrf?: string }
) {
	const token = options.token ?? SESSION_TOKEN;
	const csrf = options.csrf ?? CSRF_TOKEN;
	const sessionId = crypto.randomUUID();
	const now = Math.floor(Date.now() / 1000);
	db.execute(
		"INSERT INTO sessions (id, user_id, token_hash, csrf_hash, active_org_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
		sessionId,
		options.userId,
		await sha256(token),
		await sha256(csrf),
		options.organizationId ?? null,
		now,
		now + 3600
	);
	return { sessionId, token, csrf };
}

export interface TestContext {
	promises: Promise<unknown>[];
	waitUntil(promise: Promise<unknown>): void;
	passThroughOnException(): void;
}

export function createTestContext(): TestContext {
	return {
		promises: [],
		waitUntil(promise: Promise<unknown>) {
			this.promises.push(Promise.resolve(promise));
		},
		passThroughOnException() {
			return undefined;
		}
	};
}

export async function flushContext(context: TestContext) {
	await Promise.all(context.promises);
	context.promises = [];
}

export function sseText(text: string): string {
	return `data: ${JSON.stringify({ response: text })}\n\ndata: [DONE]\n\n`;
}

export function sseStream(text = "Defensive guidance."): ReadableStream<Uint8Array> {
	const encoder = new TextEncoder();
	return new ReadableStream({
		start(controller) {
			controller.enqueue(encoder.encode(sseText(text)));
			controller.close();
		}
	});
}

export interface TestEnvironment {
	env: Env;
	db: LocalD1;
	ctx: TestContext;
	aiCalls: Array<{ model: string; input: unknown }>;
	cleanup(): void;
}

export function createTestEnv(options: {
	appOrigin?: string | null;
	publicAppUrl?: string;
	email?: boolean;
	chatRetentionDays?: string;
	auditArchiveAfterDays?: string;
	alertWebhookUrl?: string;
	alertWebhookToken?: string;
	credentialEncryptionKey?: string | null;
	auditArchiveHmacKey?: string | null;
	aiGatewayUrl?: string;
	aiGatewayToken?: string;
	aiRun?: (model: string, input: unknown) => Promise<ReadableStream<Uint8Array>>;
} = {}): TestEnvironment {
	const db = new LocalD1();
	const ctx = createTestContext();
	const aiCalls: Array<{ model: string; input: unknown }> = [];
	const aiRun = options.aiRun ?? (async () => sseStream());
	const env = {
		DB: db as unknown as D1Database,
		AI: {
			run: async (model: string, input: unknown) => {
				aiCalls.push({ model, input });
				return aiRun(model, input);
			}
		},
		ASSETS: { fetch: async () => new Response("asset") },
		APP_ORIGIN: options.appOrigin === null ? undefined : options.appOrigin ?? APP_ORIGIN,
		PUBLIC_APP_URL: options.publicAppUrl,
		EMAIL_API_KEY: options.email ? "test-resend-key" : undefined,
		EMAIL_FROM: options.email ? "security@agentguard.test" : undefined,
		CHAT_RETENTION_DAYS: options.chatRetentionDays,
		AUDIT_ARCHIVE_AFTER_DAYS: options.auditArchiveAfterDays,
		SECURITY_ALERT_WEBHOOK_URL: options.alertWebhookUrl,
		SECURITY_ALERT_WEBHOOK_TOKEN: options.alertWebhookToken,
		CREDENTIAL_ENCRYPTION_KEY: options.credentialEncryptionKey === null ? undefined : options.credentialEncryptionKey ?? TEST_CREDENTIAL_ENCRYPTION_KEY,
		AUDIT_ARCHIVE_HMAC_KEY: options.auditArchiveHmacKey === null ? undefined : options.auditArchiveHmacKey ?? TEST_AUDIT_ARCHIVE_HMAC_KEY,
		AI_GATEWAY_URL: options.aiGatewayUrl,
		AI_GATEWAY_TOKEN: options.aiGatewayToken
	} as unknown as Env;
	return { env, db, ctx, aiCalls, cleanup: () => db.close() };
}

export function apiRequest(
	path: string,
	options: {
		method?: string;
		session?: { token: string; csrf: string };
		body?: unknown;
		headers?: Record<string, string>;
		origin?: string | false;
	} = {}
): Request {
	const method = options.method ?? (options.body === undefined ? "GET" : "POST");
	const headers = new Headers(options.headers);
	if (options.origin !== false) headers.set("Origin", options.origin ?? APP_ORIGIN);
	if (options.session) {
		headers.set("Cookie", `${SESSION_COOKIE}=${options.session.token}`);
		if (!["GET", "HEAD"].includes(method)) headers.set("X-CSRF-Token", options.session.csrf);
	}
	let body: string | undefined;
	if (options.body !== undefined) {
		headers.set("Content-Type", "application/json");
		body = JSON.stringify(options.body);
	}
	return new Request(`${APP_ORIGIN}${path}`, { method, headers, body });
}
