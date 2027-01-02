export interface Env {
	AI: Ai;
	ASSETS: { fetch: (request: Request) => Promise<Response> };
	DB: D1Database;
	CF_ACCESS_REQUIRED?: string;
	CF_ACCESS_TEAM_DOMAIN?: string;
	CF_ACCESS_AUD?: string;
	APP_ORIGIN?: string;
	EMAIL_API_KEY?: string;
	EMAIL_FROM?: string;
	PUBLIC_APP_URL?: string;
	CHAT_RETENTION_DAYS?: string;
	AUDIT_ARCHIVE_AFTER_DAYS?: string;
	SECURITY_ALERT_WEBHOOK_URL?: string;
	SECURITY_ALERT_WEBHOOK_TOKEN?: string;
	CREDENTIAL_ENCRYPTION_KEY?: string;
	AUDIT_ARCHIVE_HMAC_KEY?: string;
	AI_GATEWAY_URL?: string;
	AI_GATEWAY_TOKEN?: string;
	STRIPE_WEBHOOK_SECRET?: string;
	PLATFORM_ADMIN_TOKEN?: string;
	STRIPE_PRICE_ENTERPRISE_PILOT?: string;
	STRIPE_PRICE_ENTERPRISE_STANDARD?: string;
	STRIPE_PRICE_ENTERPRISE_PLUS?: string;
}

export interface ChatMessage {
	role: "system" | "user" | "assistant";
	content: string;
}

export type Role = "owner" | "admin" | "analyst" | "viewer";

export interface AuthUser {
	id: string;
	email: string;
	name?: string;
}

export interface SessionContext {
	user: AuthUser;
	sessionId: string;
	csrfToken: string;
	viaApiKey?: boolean;
	stepUpAt?: number | null;
	createdAt?: number;
}
