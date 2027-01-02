import { createServer } from "node:http";
import { existsSync, readFileSync, statSync } from "node:fs";
import { extname, join, normalize } from "node:path";
import worker from "../../src/index";
import { createTestEnv, type TestEnvironment } from "../helpers/platform";

const PUBLIC_DIRECTORY = normalize(join(process.cwd(), "public"));

export interface CapturedEmail {
	from: string;
	to: string[];
	subject: string;
	html: string;
}

export interface CapturedSiemRequest {
	url: string;
	event: string | null;
	signature: string | null;
	timestamp: string | null;
	body: string;
	setCookie: boolean;
}

export interface E2eServer {
	origin: string;
	test: TestEnvironment;
	capturedEmails: CapturedEmail[];
	capturedSiem: CapturedSiemRequest[];
	close(): Promise<void>;
}

async function serveAsset(request: Request): Promise<Response> {
	const url = new URL(request.url);
	let pathname = decodeURIComponent(url.pathname);
	if (pathname === "/") pathname = "/index.html";
	if (pathname.includes("\0")) return new Response("Not found", { status: 404 });
	const filePath = normalize(join(PUBLIC_DIRECTORY, pathname));
	if (!filePath.startsWith(`${PUBLIC_DIRECTORY}/`) && filePath !== PUBLIC_DIRECTORY) {
		return new Response("Not found", { status: 404 });
	}
	let target = filePath;
	if (!existsSync(target) || statSync(target).isDirectory()) {
		if (extname(pathname)) return new Response("Not found", { status: 404 });
		target = join(PUBLIC_DIRECTORY, "index.html");
	}
	const body = readFileSync(target);
	const extension = extname(target);
	const contentType = extension === ".html"
		? "text/html; charset=utf-8"
		: extension === ".js"
			? "text/javascript; charset=utf-8"
			: extension === ".css"
				? "text/css; charset=utf-8"
				: "application/octet-stream";
	return new Response(body, { headers: { "Content-Type": contentType } });
}

export async function startE2eServer(): Promise<E2eServer> {
	const test = createTestEnv({ email: true });
	const capturedEmails: CapturedEmail[] = [];
	const capturedSiem: CapturedSiemRequest[] = [];
	const originalFetch = globalThis.fetch;
	globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
		if (url === "https://api.resend.com/emails") {
			const payload = JSON.parse(String(init?.body ?? "{}")) as CapturedEmail;
			capturedEmails.push(payload);
			return new Response("{}", { status: 200, headers: { "Content-Type": "application/json" } });
		}
		if (url === "https://siem.example.test/events") {
			const headers = new Headers(init?.headers);
			capturedSiem.push({
				url,
				event: headers.get("x-agentguard-event"),
				signature: headers.get("x-agentguard-signature"),
				timestamp: headers.get("x-agentguard-timestamp"),
				body: String(init?.body ?? ""),
				setCookie: Boolean(headers.get("cookie"))
			});
			return new Response(null, { status: 204 });
		}
		return originalFetch(input, init);
	}) as typeof fetch;
	test.env.ASSETS = { fetch: serveAsset };

	let origin = "";
	const server = createServer(async (request, response) => {
		try {
			const chunks: Buffer[] = [];
			for await (const chunk of request) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
			const bodyBuffer = chunks.length ? Buffer.concat(chunks) : undefined;
			const headers = new Headers();
			for (const [key, value] of Object.entries(request.headers)) {
				if (value === undefined) continue;
				if (Array.isArray(value)) for (const item of value) headers.append(key, item);
				else headers.set(key, value);
			}
			const method = request.method ?? "GET";
			const requestUrl = `${origin}${request.url ?? "/"}`;
			const webRequest = new Request(requestUrl, {
				method,
				headers,
				body: method === "GET" || method === "HEAD" ? undefined : bodyBuffer
			});
			const pending: Promise<unknown>[] = [];
			const context = {
				waitUntil(promise: Promise<unknown>) {
					pending.push(Promise.resolve(promise));
				},
				passThroughOnException() {
					return undefined;
				}
			};
			const webResponse = await worker.fetch(webRequest, test.env, context as never);
			response.statusCode = webResponse.status;
			const setCookies = typeof webResponse.headers.getSetCookie === "function" ? webResponse.headers.getSetCookie() : [];
			webResponse.headers.forEach((value, key) => {
				if (key.toLowerCase() === "set-cookie") return;
				response.setHeader(key, value);
			});
			if (setCookies.length) response.setHeader("set-cookie", setCookies);
			if (webResponse.body) {
				const reader = webResponse.body.getReader();
				while (true) {
					const { done, value } = await reader.read();
					if (done) break;
					if (value) {
						if (!response.write(Buffer.from(value))) {
							await new Promise<void>(resolve => response.once("drain", () => resolve()));
						}
					}
				}
			}
			await Promise.all(pending);
			response.end();
		} catch {
			if (!response.headersSent) response.statusCode = 500;
			response.end("Test server error");
		}
	});
	await new Promise<void>((resolve, reject) => {
		server.once("error", reject);
		server.listen(0, () => resolve());
	});
	const address = server.address();
	if (!address || typeof address === "string") throw new Error("Test server did not bind a TCP port");
	origin = `http://localhost:${address.port}`;
	test.env.APP_ORIGIN = origin;
	test.env.PUBLIC_APP_URL = origin;

	return {
		origin,
		test,
		capturedEmails,
		capturedSiem,
		async close() {
			globalThis.fetch = originalFetch;
			server.closeAllConnections?.();
			await new Promise<void>(resolve => server.close(() => resolve()));
			test.cleanup();
		}
	};
}
