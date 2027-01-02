import { handlePlatformRequest } from "./platform";
import { verifyCloudflareAccessRequest } from "./cloudflare-access";
import { runScheduledMaintenance } from "./lifecycle";
import { runScheduledMonitoring } from "./monitoring";
import { runScheduledContractExpiry } from "./contracts";
import { runScheduledAiSecurity } from "./ai-runtime";
import { processSecurityOutbox } from "./outbox";
import type { Env } from "./types";

const CONTENT_SECURITY_POLICY = [
	"default-src 'self'",
	"base-uri 'none'",
	"frame-ancestors 'none'",
	"form-action 'self'",
	"script-src 'self'",
	"style-src 'self' 'unsafe-inline'",
	"img-src 'self' data:",
	"connect-src 'self'",
	"object-src 'none'"
].join("; ");

function secureResponse(response: Response): Response {
	const headers = new Headers(response.headers);
	headers.set("X-Content-Type-Options", "nosniff");
	headers.set("X-Frame-Options", "DENY");
	headers.set("Referrer-Policy", "no-referrer");
	headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
	headers.set("Cross-Origin-Opener-Policy", "same-origin");
	headers.set("Strict-Transport-Security", "max-age=31536000");
	headers.set("Content-Security-Policy", CONTENT_SECURITY_POLICY);
	return new Response(response.body, {
		status: response.status,
		statusText: response.statusText,
		headers
	});
}

function logScheduledFailure(event: string, error: unknown): void {
	console.error(JSON.stringify({
		event,
		errorName: error instanceof Error ? error.name : "UnknownError"
	}));
}

export default {
	async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
		const accessFailure = await verifyCloudflareAccessRequest(request, env);
		if (accessFailure) return secureResponse(accessFailure);
		const response = await handlePlatformRequest(request, env, ctx);
		return secureResponse(response);
	},
	async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
		const task = (async () => {
			const now = Math.floor(Date.now() / 1000);
			const minute = new Date(controller.scheduledTime).getUTCMinutes();
			if (minute % 15 === 0) {
				try {
					await runScheduledMaintenance(env, now);
				} catch (error) {
					logScheduledFailure("scheduled_maintenance_failed", error);
				}
				try {
					await runScheduledMonitoring(env, now);
				} catch (error) {
					logScheduledFailure("scheduled_monitoring_failed", error);
				}
				try {
					await runScheduledContractExpiry(env, now);
				} catch (error) {
					logScheduledFailure("scheduled_contract_expiry_failed", error);
				}
				try {
					await runScheduledAiSecurity(env, now);
				} catch (error) {
					logScheduledFailure("scheduled_ai_security_failed", error);
				}
			}
			try {
				await processSecurityOutbox(env);
			} catch (error) {
				logScheduledFailure("scheduled_outbox_failed", error);
			}
		})();
		ctx.waitUntil(task);
	}
} satisfies ExportedHandler<Env>;
