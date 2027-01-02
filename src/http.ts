export type JsonRecord = Record<string, unknown>;

export function isRecord(value: unknown): value is JsonRecord {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function nowSeconds(): number {
	return Math.floor(Date.now() / 1000);
}

export function json(data: unknown, status = 200, headers?: HeadersInit): Response {
	const resultHeaders = new Headers(headers);
	resultHeaders.set("Content-Type", "application/json; charset=utf-8");
	resultHeaders.set("Cache-Control", "no-store");
	return new Response(JSON.stringify(data), { status, headers: resultHeaders });
}

export function fail(message: string, status: number): Response {
	return json({ error: message }, status);
}

export function asString(value: unknown, max = 160): string | null {
	return typeof value === "string" && value.trim().length > 0 && value.trim().length <= max
		? value.trim()
		: null;
}

export async function readJsonBody(
	request: Request,
	maxBytes = 64 * 1024,
	acceptedContentTypes: readonly string[] = ["application/json"]
): Promise<JsonRecord | Response> {
	const contentType = request.headers.get("content-type")?.split(";")[0].trim().toLowerCase();
	if (!contentType || !acceptedContentTypes.includes(contentType)) return fail("Content-Type must be application/json", 415);
	const declared = request.headers.get("content-length");
	if (declared !== null) {
		const length = Number(declared);
		if (!/^\d+$/.test(declared)) return fail("Invalid content length", 400);
		if (length > maxBytes) return fail("Request body is too large", 413);
	}
	if (!request.body) return fail("Request body is required", 400);
	const reader = request.body.getReader();
	const chunks: Uint8Array[] = [];
	let size = 0;
	try {
		while (true) {
			const { done, value } = await reader.read();
			if (done) break;
			if (!value) continue;
			size += value.byteLength;
			if (size > maxBytes) {
				await reader.cancel();
				return fail("Request body is too large", 413);
			}
			chunks.push(value);
		}
	} catch {
		return fail("Invalid request body", 400);
	} finally {
		reader.releaseLock();
	}
	const bytes = new Uint8Array(size);
	let offset = 0;
	for (const chunk of chunks) {
		bytes.set(chunk, offset);
		offset += chunk.byteLength;
	}
	try {
		const parsed: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
		return isRecord(parsed) ? parsed : fail("Invalid request format", 400);
	} catch {
		return fail("Invalid JSON body", 400);
	}
}
