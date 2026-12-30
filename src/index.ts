import { handlePlatformRequest } from "./platform";
import { runScheduledMaintenance } from "./lifecycle";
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

export default {
	async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
		const response = await handlePlatformRequest(request, env, ctx);
		return secureResponse(response);
	},
	async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
		const task = (async () => {
			const now = Math.floor(Date.now() / 1000);
			const minute = new Date(controller.scheduledTime).getUTCMinutes();
			if (minute % 15 === 0) {
				await runScheduledMaintenance(env, now);
			}
			await processSecurityOutbox(env);
		})().catch(error => {
			console.error(JSON.stringify({
				event: "scheduled_maintenance_failed",
				errorName: error instanceof Error ? error.name : "UnknownError"
			}));
		});
		ctx.waitUntil(task);
	}
} satisfies ExportedHandler<Env>;
