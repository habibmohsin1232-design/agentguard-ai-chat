import type { Env } from "./types";
import { configuredSiemWebhook } from "./siem";

export const DEFAULT_MODEL_ID = "@cf/google/gemma-4-26b-a4b-it";

export interface ModelRunResult {
	stream: ReadableStream<Uint8Array>;
	provider: "ai_gateway" | "workers_ai";
}

/**
 * Optional Cloudflare AI Gateway base URL. Accepts only a canonical HTTPS URL
 * without credentials, query, or fragment. The Workers runtime flag
 * global_fetch_strictly_public blocks private-network fetches.
 */
export function configuredAiGateway(env: Pick<Env, "AI_GATEWAY_URL">): string | null {
	return configuredSiemWebhook(env.AI_GATEWAY_URL);
}

export async function runChatModel(
	env: Env,
	messages: Array<{ role: string; content: string }>,
	model = DEFAULT_MODEL_ID
): Promise<ModelRunResult> {
	const gateway = configuredAiGateway(env);
	if (gateway) {
		const controller = new AbortController();
		const timeout = setTimeout(() => controller.abort(), 30000);
		try {
			const base = gateway.replace(/\/+$/, "");
			const url = `${base}/workers-ai/${model}`;
			const headers: Record<string, string> = { "Content-Type": "application/json" };
			if (env.AI_GATEWAY_TOKEN && env.AI_GATEWAY_TOKEN.trim()) headers.Authorization = `Bearer ${env.AI_GATEWAY_TOKEN.trim()}`;
			const response = await fetch(url, {
				method: "POST",
				headers,
				body: JSON.stringify({ messages, max_tokens: 1024, stream: true }),
				redirect: "error",
				signal: controller.signal
			});
			if (response.ok && response.body) {
				return { stream: response.body, provider: "ai_gateway" };
			}
		} catch {
			// Fall back to Workers AI below.
		} finally {
			clearTimeout(timeout);
		}
	}
	const stream = await env.AI.run(model, {
		messages: messages as AiTextGenerationInput["messages"],
		max_tokens: 1024,
		stream: true
	} satisfies AiTextGenerationInput & { stream: true });
	if (!(stream instanceof ReadableStream)) throw new Error("Model stream unavailable");
	return { stream, provider: "workers_ai" };
}
