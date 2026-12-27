export interface Env {
	AI: Ai;
	ASSETS: { fetch: (request: Request) => Promise<Response> };
	DB: D1Database;
	APP_ORIGIN?: string;
	EMAIL_API_KEY?: string;
	EMAIL_FROM?: string;
	PUBLIC_APP_URL?: string;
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
}
