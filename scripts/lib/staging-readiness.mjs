import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const PLACEHOLDER_VALUES = new Set([
	"example",
	"placeholder",
	"redacted",
	"change-me",
	"changeme",
	"replace-me",
	"replace_me",
	"your-api-key",
	"your_api_key",
	"not-set",
	"none",
	"null",
	"undefined",
	"***"
]);
const PRIVATE_HOST_SUFFIXES = [".localhost", ".local", ".internal", ".home.arpa"];

function resolveFrom(root, value) {
	return isAbsolute(value) ? value : resolve(root, value);
}

function safeReadText(path) {
	try {
		return readFileSync(path, "utf8");
	} catch {
		return null;
	}
}

function stripComments(source) {
	return source
		.replace(/\/\*[\s\S]*?\*\//g, "")
		.split(/\r?\n/)
		.map(line => line.replace(/(^|[^:])\/\/.*$/, "$1"))
		.join("\n");
}

function looksPlaceholder(value) {
	if (typeof value !== "string") return true;
	const normalized = value.trim().toLowerCase();
	if (!normalized) return true;
	if (PLACEHOLDER_VALUES.has(normalized)) return true;
	if (/^<[^>]+>$/.test(normalized) || /^\$\{[^}]+\}$/.test(normalized) || /^\{\{[^}]+\}\}$/.test(normalized)) return true;
	return /^(your|change|replace)[-_]/.test(normalized);
}

export function parseJsonc(text) {
	let withoutComments = "";
	let inString = false;
	let quote = "";
	let escaped = false;
	for (let index = 0; index < text.length; index++) {
		const current = text[index];
		const next = text[index + 1];
		if (inString) {
			withoutComments += current;
			if (escaped) escaped = false;
			else if (current === "\\") escaped = true;
			else if (current === quote) inString = false;
			continue;
		}
		if (current === "\"" || current === "'") {
			inString = true;
			quote = current;
			withoutComments += current;
			continue;
		}
		if (current === "/" && next === "/") {
			while (index < text.length && text[index] !== "\n") index++;
			withoutComments += "\n";
			continue;
		}
		if (current === "/" && next === "*") {
			index += 2;
			while (index < text.length && !(text[index] === "*" && text[index + 1] === "/")) index++;
			index += 1;
			continue;
		}
		withoutComments += current;
	}

	let output = "";
	inString = false;
	quote = "";
	escaped = false;
	for (let index = 0; index < withoutComments.length; index++) {
		const current = withoutComments[index];
		if (inString) {
			output += current;
			if (escaped) escaped = false;
			else if (current === "\\") escaped = true;
			else if (current === quote) inString = false;
			continue;
		}
		if (current === "\"" || current === "'") {
			inString = true;
			quote = current;
			output += current;
			continue;
		}
		if (current === ",") {
			let lookahead = index + 1;
			while (lookahead < withoutComments.length && /\s/.test(withoutComments[lookahead])) lookahead++;
			const next = withoutComments[lookahead];
			if (next === "}" || next === "]") continue;
		}
		output += current;
	}
	return JSON.parse(output);
}

export function parseEnvFile(text) {
	const values = {};
	for (const rawLine of text.split(/\r?\n/)) {
		const line = rawLine.trim();
		if (!line || line.startsWith("#")) continue;
		const separator = line.indexOf("=");
		if (separator <= 0) continue;
		const key = line.slice(0, separator).trim();
		let value = line.slice(separator + 1).trim();
		if ((value.startsWith("\"") && value.endsWith("\"")) || (value.startsWith("'") && value.endsWith("'"))) {
			value = value.slice(1, -1);
		}
		if (/^[A-Z0-9_]+$/.test(key)) values[key] = value;
	}
	return values;
}

export function validCanonicalHttpsOrigin(value) {
	if (typeof value !== "string") return false;
	const trimmed = value.trim();
	if (!trimmed || trimmed.length > 2048) return false;
	try {
		const url = new URL(trimmed);
		if (url.protocol !== "https:") return false;
		if (url.username || url.password || url.search || url.hash) return false;
		if (url.pathname !== "/") return false;
		return url.origin === trimmed;
	} catch {
		return false;
	}
}

function validHttpsEndpoint(value) {
	if (typeof value !== "string") return false;
	const trimmed = value.trim();
	if (!trimmed || trimmed.length > 2048) return false;
	try {
		const url = new URL(trimmed);
		if (url.protocol !== "https:" || url.username || url.password || url.hash || url.search) return false;
		if (url.port && url.port !== "443") return false;
		const hostname = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
		if (!hostname || hostname === "localhost" || hostname.endsWith(".")) return false;
		if (PRIVATE_HOST_SUFFIXES.some(suffix => hostname === suffix.slice(1) || hostname.endsWith(suffix))) return false;
		if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname)) {
			const [a, b] = hostname.split(".").map(Number);
			if (a === 0 || a === 10 || a === 127 || a >= 224 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127)) return false;
		}
		return true;
	} catch {
		return false;
	}
}

function validEncryptionKey(value) {
	if (looksPlaceholder(value)) return false;
	try {
		const bytes = Buffer.from(String(value).trim().replaceAll("-", "+").replaceAll("_", "/"), "base64");
		return bytes.length === 32;
	} catch {
		return false;
	}
}

function validHmacKey(value) {
	return typeof value === "string" && value.trim().length >= 32 && value.trim().length <= 4096 && !looksPlaceholder(value);
}

export function checkD1Config({ config, configError }) {
	const blockers = [];
	const details = {};
	if (configError || !config || typeof config !== "object") {
		return { id: "d1", status: "blocker", blockers: ["CONFIG_UNREADABLE"], details: {} };
	}
	const bindings = Array.isArray(config.d1_databases) ? config.d1_databases : [];
	const binding = bindings.find(item => item && item.binding === "DB");
	const previewBindings = Array.isArray(config.previews?.d1_databases) ? config.previews.d1_databases : [];
	const previewIds = new Set(previewBindings.map(item => item?.database_id).filter(value => typeof value === "string" && value));
	const previewNames = new Set(previewBindings.map(item => item?.database_name).filter(value => typeof value === "string" && value));
	if (!binding) {
		blockers.push("D1_BINDING_MISSING");
		details.binding = "missing";
	} else {
		details.binding = "DB";
		const name = typeof binding.database_name === "string" ? binding.database_name.trim() : "";
		const id = typeof binding.database_id === "string" ? binding.database_id.trim() : "";
		const isPreview = previewIds.has(id) || previewNames.has(name) || /\bpreview\b/i.test(name);
		if (!name || looksPlaceholder(name)) {
			blockers.push("D1_DATABASE_NAME_INVALID");
		} else if (isPreview) {
			blockers.push("D1_PREVIEW_DATABASE_FORBIDDEN");
			details.database_name = "redacted_preview";
		} else {
			details.database_name = name;
		}
		if (!UUID_PATTERN.test(id)) {
			blockers.push("D1_DATABASE_ID_INVALID");
			details.database_id_format = "invalid";
		} else if (previewIds.has(id)) {
			blockers.push("D1_PREVIEW_DATABASE_FORBIDDEN");
			details.database_id_format = "redacted_preview";
		} else {
			details.database_id_format = "valid_not_verified";
		}
	}
	details.remote_verification = "not_performed";
	return { id: "d1", status: blockers.length ? "blocker" : "pass", blockers, details };
}

export function checkWorkersAI({ config, configError, platformSource, aiSource }) {
	const blockers = [];
	const details = {};
	if (configError || !config || typeof config !== "object") {
		return { id: "workers_ai", status: "blocker", blockers: ["CONFIG_UNREADABLE"], details: {} };
	}
	const binding = config.ai && typeof config.ai === "object" ? config.ai.binding : null;
	if (typeof binding !== "string" || !binding.trim()) {
		blockers.push("AI_BINDING_MISSING");
		details.binding = "missing";
	} else if (binding !== "AI") {
		blockers.push("AI_BINDING_NAME_MISMATCH");
		details.binding = "mismatched";
	} else {
		details.binding = "AI";
	}
	const combined = `${platformSource ?? ""}\n${aiSource ?? ""}`;
	if (!/DEFAULT_MODEL_ID\s*=\s*"@cf\/[a-z0-9.-]+\/[a-z0-9.-]+"/i.test(combined)) {
		blockers.push("AI_MODEL_NOT_CONFIGURED");
		details.model_configured = false;
	} else {
		details.model_configured = true;
	}
	if (!/env\.AI\.run\s*\(/.test(combined)) {
		blockers.push("AI_RUNTIME_CALL_MISSING");
	}
	if (platformSource && !/runChatModel\s*\(/.test(stripComments(platformSource))) {
		blockers.push("AI_RUNTIME_ADAPTER_MISSING");
	}
	details.provider_adapter = "checked";
	return { id: "workers_ai", status: blockers.length ? "blocker" : "pass", blockers, details };
}

export function checkCookieSettings({ platformSource, indexSource }) {
	const blockers = [];
	if (!platformSource) {
		return { id: "cookies", status: "blocker", blockers: ["PLATFORM_SOURCE_UNREADABLE"], details: {} };
	}
	const source = stripComments(platformSource);
	const cookieBlockMatch = /function makeCookie\([^)]*\)[^{]*\{[\s\S]*?\n\}/.exec(source);
	const cookieBlock = cookieBlockMatch?.[0] ?? "";
	if (!/SESSION_COOKIE\s*=\s*"__Host-[^"]+"/.test(source)) blockers.push("COOKIE_HOST_PREFIX_MISSING");
	if (!/MFA_COOKIE\s*=\s*"__Host-[^"]+"/.test(source)) blockers.push("COOKIE_HOST_PREFIX_MISSING");
	if (!/OIDC_COOKIE\s*=\s*"__Host-[^"]+"/.test(source)) blockers.push("COOKIE_HOST_PREFIX_MISSING");
	if (!cookieBlock.includes("HttpOnly")) blockers.push("COOKIE_HTTPONLY_MISSING");
	if (!cookieBlock.includes("Secure")) blockers.push("COOKIE_SECURE_MISSING");
	if (!cookieBlock.includes("SameSite=Strict")) blockers.push("COOKIE_SAMESITE_STRICT_MISSING");
	if (!cookieBlock.includes("Path=/")) blockers.push("COOKIE_PATH_MISSING");
	const index = stripComments(indexSource ?? "");
	if (!index.includes("Strict-Transport-Security")) blockers.push("HSTS_HEADER_MISSING");
	return {
		id: "cookies",
		status: blockers.length ? "blocker" : "pass",
		blockers,
		details: {
			session_cookie_prefix: /SESSION_COOKIE\s*=\s*"__Host-/.test(source) ? "__Host-" : "missing",
			attributes_checked: ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"],
			cookie_attributes_configured: cookieBlock.length > 0,
			hsts_header_configured: index.includes("Strict-Transport-Security")
		}
	};
}

export function checkEmailConfiguration({ env }) {
	const blockers = [];
	const details = {};
	const appOrigin = typeof env.APP_ORIGIN === "string" ? env.APP_ORIGIN.trim() : "";
	if (!appOrigin) blockers.push("APP_ORIGIN_MISSING");
	else if (!validCanonicalHttpsOrigin(appOrigin)) blockers.push("APP_ORIGIN_INVALID");
	details.app_origin_configured = Boolean(appOrigin);
	details.app_origin_https = validCanonicalHttpsOrigin(appOrigin);

	const publicUrl = typeof env.PUBLIC_APP_URL === "string" ? env.PUBLIC_APP_URL.trim() : "";
	if (publicUrl) {
		if (!validCanonicalHttpsOrigin(publicUrl)) blockers.push("PUBLIC_APP_URL_INVALID");
		else if (appOrigin && publicUrl !== appOrigin) blockers.push("PUBLIC_APP_URL_MISMATCH");
	}
	details.public_app_url_configured = Boolean(publicUrl);

	const from = typeof env.EMAIL_FROM === "string" ? env.EMAIL_FROM.trim() : "";
	if (!from) blockers.push("EMAIL_FROM_MISSING");
	else if (looksPlaceholder(from) || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(from)) blockers.push("EMAIL_FROM_INVALID");
	details.email_from_configured = Boolean(from);

	const apiKey = typeof env.EMAIL_API_KEY === "string" ? env.EMAIL_API_KEY.trim() : "";
	if (!apiKey) blockers.push("EMAIL_API_KEY_MISSING");
	else if (looksPlaceholder(apiKey)) blockers.push("EMAIL_API_KEY_INVALID");
	details.email_api_key_configured = Boolean(apiKey);

	const alertUrl = typeof env.SECURITY_ALERT_WEBHOOK_URL === "string" ? env.SECURITY_ALERT_WEBHOOK_URL.trim() : "";
	if (alertUrl && !validHttpsEndpoint(alertUrl)) blockers.push("ALERT_WEBHOOK_URL_INVALID");
	details.alert_webhook_configured = Boolean(alertUrl);
	details.alert_webhook_valid = !alertUrl || validHttpsEndpoint(alertUrl);

	return { id: "email", status: blockers.length ? "blocker" : "pass", blockers, details };
}

export function checkEnterpriseSecrets({ env }) {
	const blockers = [];
	const encryptionKey = env.CREDENTIAL_ENCRYPTION_KEY;
	const archiveKey = env.AUDIT_ARCHIVE_HMAC_KEY;
	if (!validEncryptionKey(encryptionKey)) blockers.push(encryptionKey ? "CREDENTIAL_ENCRYPTION_KEY_INVALID" : "CREDENTIAL_ENCRYPTION_KEY_MISSING");
	if (!validHmacKey(archiveKey)) blockers.push(archiveKey ? "AUDIT_ARCHIVE_HMAC_KEY_INVALID" : "AUDIT_ARCHIVE_HMAC_KEY_MISSING");
	const gatewayUrl = typeof env.AI_GATEWAY_URL === "string" ? env.AI_GATEWAY_URL.trim() : "";
	if (gatewayUrl && !validHttpsEndpoint(gatewayUrl)) blockers.push("AI_GATEWAY_URL_INVALID");
	return {
		id: "enterprise",
		status: blockers.length ? "blocker" : "pass",
		blockers,
		details: {
			credential_encryption_key_configured: validEncryptionKey(encryptionKey),
			audit_archive_hmac_key_configured: validHmacKey(archiveKey),
			ai_gateway_configured: Boolean(gatewayUrl),
			ai_gateway_valid: !gatewayUrl || validHttpsEndpoint(gatewayUrl),
			backup_hmac_key_configured_for_cli: validHmacKey(env.BACKUP_HMAC_KEY)
		}
	};
}

export function checkMigrationFiles({ migrationsDirectory, config, localDbPath }) {
	const blockers = [];
	const details = {};
	if (!existsSync(migrationsDirectory) || !statSync(migrationsDirectory).isDirectory()) {
		return { id: "migrations", status: "blocker", blockers: ["MIGRATIONS_DIRECTORY_MISSING"], details: {} };
	}
	const files = readdirSync(migrationsDirectory).filter(name => name.endsWith(".sql")).sort();
	if (!files.length) blockers.push("MIGRATION_FILES_MISSING");
	const numbers = [];
	for (const file of files) {
		const match = /^(\d{4})_[a-z0-9_]+\.sql$/.exec(file);
		if (!match) {
			blockers.push("MIGRATION_FILENAME_INVALID");
			continue;
		}
		numbers.push(Number(match[1]));
	}
	if (numbers.length) {
		if (numbers[0] !== 1) blockers.push("MIGRATION_SEQUENCE_START_INVALID");
		for (let index = 1; index < numbers.length; index++) {
			if (numbers[index] !== numbers[index - 1] + 1) {
				blockers.push("MIGRATION_SEQUENCE_GAP");
				break;
			}
		}
	}
	if (!files.includes("0001_platform.sql")) blockers.push("BASE_MIGRATION_MISSING");
	details.files = files;

	const configuredDir = config && Array.isArray(config.d1_databases)
		? config.d1_databases.find(item => item && item.binding === "DB")?.migrations_dir
		: null;
	if (configuredDir && typeof configuredDir === "string") {
		details.configured_migrations_dir = configuredDir;
	} else {
		details.configured_migrations_dir = "default";
	}
	details.remote_verification = "not_performed";

	if (localDbPath) {
		const dbPath = resolve(localDbPath);
		if (!existsSync(dbPath)) {
			blockers.push("LOCAL_DATABASE_NOT_FOUND");
			details.local_applied = "not_available";
		} else {
			try {
				const db = new DatabaseSync(dbPath, { readOnly: true });
				try {
					const table = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'd1_migrations'").get();
					if (!table) {
						details.local_applied = "not_tracked";
						details.local_missing = files;
						blockers.push("LOCAL_MIGRATIONS_NOT_TRACKED");
					} else {
						const rows = db.prepare("SELECT name FROM d1_migrations ORDER BY name").all();
						const applied = new Set(rows.map(row => String(row.name).split("/").pop()));
						const missing = files.filter(file => !applied.has(file));
						details.local_applied = missing.length ? "pending" : "complete";
						details.local_missing = missing;
						if (missing.length) blockers.push("LOCAL_MIGRATIONS_PENDING");
					}
				} finally {
					db.close();
				}
			} catch {
				blockers.push("LOCAL_DATABASE_READ_FAILED");
				details.local_applied = "unreadable";
			}
		}
	} else {
		details.local_applied = "not_checked";
	}
	return { id: "migrations", status: blockers.length ? "blocker" : "pass", blockers, details };
}


export function checkCloudflareAccess({ env, indexSource }) {
	const blockers = [];
	const setting = typeof env.CF_ACCESS_REQUIRED === "string" ? env.CF_ACCESS_REQUIRED.trim().toLowerCase() : "";
	const teamDomain = typeof env.CF_ACCESS_TEAM_DOMAIN === "string" ? env.CF_ACCESS_TEAM_DOMAIN.trim() : "";
	const audience = typeof env.CF_ACCESS_AUD === "string" ? env.CF_ACCESS_AUD.trim() : "";
	if (setting && setting !== "true" && setting !== "false") blockers.push("CF_ACCESS_REQUIRED_INVALID");
	const enabled = setting === "true" || Boolean(teamDomain || audience);
	if (enabled) {
		if (!teamDomain) {
			blockers.push("CF_ACCESS_TEAM_DOMAIN_MISSING");
		} else {
			try {
				const url = new URL(teamDomain);
				if (url.protocol !== "https:" || url.username || url.password || url.pathname !== "/" || url.search || url.hash ||
					url.origin !== teamDomain || !url.hostname.endsWith(".cloudflareaccess.com") || url.hostname === "cloudflareaccess.com") {
					blockers.push("CF_ACCESS_TEAM_DOMAIN_INVALID");
				}
			} catch {
				blockers.push("CF_ACCESS_TEAM_DOMAIN_INVALID");
			}
		}
		if (!audience) blockers.push("CF_ACCESS_AUD_MISSING");
		else if (audience.length > 2048 || looksPlaceholder(audience) || /\s/.test(audience)) blockers.push("CF_ACCESS_AUD_INVALID");
	}
	const source = stripComments(indexSource ?? "");
	const gatePresent = /verifyCloudflareAccessRequest\(request,\s*env\)/.test(source) &&
		/if\s*\(accessFailure\)\s*return\s+secureResponse\(accessFailure\)/.test(source);
	if (!gatePresent) blockers.push("ACCESS_GATE_NOT_ENFORCED");
	return {
		id: "cloudflare_access",
		status: blockers.length ? "blocker" : "pass",
		blockers,
		details: {
			mode: enabled ? (setting === "true" ? "required" : "configured") : "not_configured_optional",
			team_domain_configured: Boolean(teamDomain),
			audience_configured: Boolean(audience),
			worker_gate_present: gatePresent
		}
	};
}

export function checkScheduledTasks({ config, indexSource }) {
	const blockers = [];
	const crons = Array.isArray(config?.triggers?.crons) ? config.triggers.crons : [];
	if (!crons.includes("* * * * *")) blockers.push("MINUTE_CRON_MISSING");
	const source = stripComments(indexSource ?? "");
	if (!/await\s+processSecurityOutbox\(env\)/.test(source)) blockers.push("SECURITY_OUTBOX_SCHEDULE_MISSING");
	if (!/minute\s*%\s*15\s*===\s*0/.test(source) ||
		!/runScheduledMaintenance\(env,\s*now\)/.test(source) ||
		!/runScheduledMonitoring\(env,\s*now\)/.test(source) ||
		!/runScheduledAiSecurity\(env,\s*now\)/.test(source) ||
		!/runScheduledContractExpiry\(env,\s*now\)/.test(source)) {
		blockers.push("QUARTER_HOUR_MAINTENANCE_SCHEDULE_MISSING");
	}
	return {
		id: "scheduled_tasks",
		status: blockers.length ? "blocker" : "pass",
		blockers,
		details: {
			minute_cron_configured: crons.includes("* * * * *"),
			outbox_processor_configured: /await\s+processSecurityOutbox\(env\)/.test(source),
			quarter_hour_maintenance_configured: !blockers.includes("QUARTER_HOUR_MAINTENANCE_SCHEDULE_MISSING")
		}
	};
}

export function runStagingReadiness(options = {}) {
	const root = resolve(options.rootDir ?? process.cwd());
	const configPath = resolveFrom(root, options.configPath ?? "wrangler.jsonc");
	const platformSourcePath = resolveFrom(root, options.platformSourcePath ?? "src/platform.ts");
	const aiSourcePath = resolveFrom(root, options.aiSourcePath ?? "src/ai.ts");
	const indexSourcePath = resolveFrom(root, options.indexSourcePath ?? "src/index.ts");
	const env = options.env ?? process.env;
	const localDbPath = options.localDbPath ? resolveFrom(root, options.localDbPath) : null;

	let config = null;
	let configError = null;
	try {
		config = parseJsonc(readFileSync(configPath, "utf8"));
	} catch {
		configError = "unreadable_or_invalid_json";
	}
	const configuredMigrationsDir = config && Array.isArray(config.d1_databases)
		? config.d1_databases.find(item => item && item.binding === "DB")?.migrations_dir
		: null;
	const migrationsDirectory = typeof options.migrationsDirectory === "string" && options.migrationsDirectory
		? resolveFrom(root, options.migrationsDirectory)
		: typeof configuredMigrationsDir === "string" && configuredMigrationsDir
			? resolveFrom(root, configuredMigrationsDir)
			: resolveFrom(root, "migrations");
	const platformSource = safeReadText(platformSourcePath);
	const aiSource = safeReadText(aiSourcePath);
	const indexSource = safeReadText(indexSourcePath);

	const checks = [
		checkD1Config({ config, configError }),
		checkWorkersAI({ config, configError, platformSource, aiSource }),
		checkCookieSettings({ platformSource, indexSource }),
		checkEmailConfiguration({ env }),
		checkEnterpriseSecrets({ env }),
		checkCloudflareAccess({ env, indexSource }),
		checkScheduledTasks({ config, indexSource }),
		checkMigrationFiles({ migrationsDirectory, config, localDbPath })
	];
	const blockers = checks.flatMap(check => check.blockers.map(code => ({ check: check.id, code })));
	const databaseName = checks.find(check => check.id === "d1")?.details?.database_name;
	const safeDatabaseName = databaseName && !/redacted/i.test(databaseName) ? databaseName : "<database-name>";
	return {
		ready: blockers.length === 0,
		staticChecksOnly: true,
		remoteVerified: false,
		status: blockers.length === 0 ? "static_checks_passed" : "blocked",
		generatedAt: new Date().toISOString(),
		checks,
		blockers,
		notes: [
			"This script performs offline static checks only. It makes no network calls and verifies no remote resource.",
			"ready=true means all offline blockers are resolved. It does not prove live staging behavior, credential validity, or remote migration state.",
			"Verify the remote D1 database identity and migration state with Wrangler before deployment.",
			`Run: npx wrangler d1 info ${safeDatabaseName} --config ${configPath}`,
			`Run: npx wrangler d1 migrations list ${safeDatabaseName} --remote --config ${configPath}`,
			"Verify Workers AI or AI Gateway model access, OIDC provider discovery, SIEM delivery, cookie behavior over HTTPS, and real email delivery in staging."
		]
	};
}
