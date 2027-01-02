const REQUIRED_SECURITY_HEADERS = [
	["x-content-type-options", value => value?.toLowerCase() === "nosniff"],
	["x-frame-options", value => value?.toUpperCase() === "DENY"],
	["referrer-policy", value => value?.toLowerCase() === "no-referrer"],
	["strict-transport-security", value => Boolean(value && /(?:^|;)\s*max-age=31536000(?:;|$)/i.test(value))],
	["content-security-policy", value => Boolean(value && /frame-ancestors\s+'none'/i.test(value))]
];

function failed(id, code) {
	return { id, status: "fail", code };
}

function passed(id) {
	return { id, status: "pass" };
}

function canonicalHttpsOrigin(value) {
	if (typeof value !== "string" || !value.trim() || value.length > 2048) return null;
	try {
		const url = new URL(value.trim());
		if (url.protocol !== "https:" || url.username || url.password || url.pathname !== "/" || url.search || url.hash) return null;
		if (url.origin !== value.trim()) return null;
		return url.origin;
	} catch {
		return null;
	}
}

/**
 * Read-only smoke checks for an already-deployed HTTPS staging Worker.
 * It sends only unauthenticated GET requests to /api/health and /.
 */
export async function runStagingSmoke({ baseUrl, fetchImpl = fetch, timeoutMs = 8000 } = {}) {
	const origin = canonicalHttpsOrigin(baseUrl);
	if (!origin) {
		return {
			ready: false,
			remoteVerified: false,
			checks: [failed("target", "HTTPS_ORIGIN_REQUIRED")],
			note: "Provide a canonical HTTPS origin. No request was sent."
		};
	}
	const checks = [];
	let healthResponse = null;
	let healthBody = null;
	try {
		healthResponse = await fetchImpl(new URL("/api/health", origin), {
			method: "GET",
			redirect: "manual",
			cache: "no-store",
			signal: AbortSignal.timeout(timeoutMs)
		});
		if (healthResponse.status !== 200 || healthResponse.redirected) {
			checks.push(failed("health_http", "HEALTH_ENDPOINT_NOT_200"));
		} else {
			checks.push(passed("health_http"));
		}
		try {
			healthBody = await healthResponse.json();
		} catch {
			healthBody = null;
		}
		const validBody = healthBody && typeof healthBody === "object" &&
			healthBody.status === "ok" &&
			healthBody.service === "AgentGuard Global" &&
			healthBody.database === "ok" &&
			typeof healthBody.timestamp === "number";
		checks.push(validBody ? passed("health_payload") : failed("health_payload", "SERVICE_OR_DATABASE_UNHEALTHY"));
		const missingHeaders = REQUIRED_SECURITY_HEADERS
			.filter(([name, validate]) => !validate(healthResponse.headers.get(name)))
			.map(([name]) => name);
		checks.push(missingHeaders.length
			? failed("security_headers", "REQUIRED_SECURITY_HEADERS_MISSING")
			: passed("security_headers"));
		if (healthResponse.headers.get("cache-control")?.toLowerCase().includes("no-store")) {
			checks.push(passed("health_cache_control"));
		} else {
			checks.push(failed("health_cache_control", "HEALTH_CACHE_NOT_DISABLED"));
		}
	} catch (error) {
		checks.push(failed("health_http", error instanceof Error && error.name === "TimeoutError" ? "HEALTH_REQUEST_TIMEOUT" : "HEALTH_REQUEST_FAILED"));
		checks.push(failed("health_payload", "SERVICE_OR_DATABASE_UNHEALTHY"));
		checks.push(failed("security_headers", "REQUIRED_SECURITY_HEADERS_UNAVAILABLE"));
		checks.push(failed("health_cache_control", "HEALTH_CACHE_NOT_DISABLED"));
	}

	try {
		const dashboard = await fetchImpl(new URL("/", origin), {
			method: "GET",
			redirect: "manual",
			cache: "no-store",
			signal: AbortSignal.timeout(timeoutMs)
		});
		const contentType = dashboard.headers.get("content-type") ?? "";
		const html = dashboard.status === 200 && !dashboard.redirected && /text\/html/i.test(contentType)
			? await dashboard.text()
			: "";
		checks.push(html.includes("AgentGuard Global") ? passed("dashboard") : failed("dashboard", "DASHBOARD_NOT_SERVED"));
	} catch (error) {
		checks.push(failed("dashboard", error instanceof Error && error.name === "TimeoutError" ? "DASHBOARD_REQUEST_TIMEOUT" : "DASHBOARD_REQUEST_FAILED"));
	}
	return {
		ready: checks.every(check => check.status === "pass"),
		remoteVerified: checks.every(check => check.status === "pass"),
		checks,
		note: "Read-only unauthenticated GET checks only. This does not verify login, provider integrations, scheduled jobs, or customer workflows."
	};
}
