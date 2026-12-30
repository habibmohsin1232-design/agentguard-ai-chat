import type { Env, Role } from "./types";

const PASSWORD_ITERATIONS = 210_000;
const PASSWORD_BYTES = 32;

export function randomToken(bytes = 32): string {
	const value = crypto.getRandomValues(new Uint8Array(bytes));
	return toBase64Url(value);
}

export function toBase64Url(value: Uint8Array): string {
	let binary = "";
	for (const byte of value) binary += String.fromCharCode(byte);
	return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/g, "");
}

export function fromBase64Url(value: string): Uint8Array {
	const normalized = value.replaceAll("-", "+").replaceAll("_", "/");
	const binary = atob(normalized + "=".repeat((4 - (normalized.length % 4)) % 4));
	return Uint8Array.from(binary, char => char.charCodeAt(0));
}

export async function sha256(value: string): Promise<string> {
	const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
	return toBase64Url(new Uint8Array(digest));
}

function decodeKeyBytes(value: unknown): Uint8Array | null {
	if (typeof value !== "string") return null;
	const trimmed = value.trim();
	if (!trimmed || trimmed.length > 4096) return null;
	try {
		const bytes = fromBase64Url(trimmed);
		return bytes.length === 32 ? bytes : null;
	} catch {
		return null;
	}
}

export function validEncryptionKey(value: unknown): boolean {
	return decodeKeyBytes(value) !== null;
}

export function validHmacKey(value: unknown): boolean {
	return typeof value === "string" && value.trim().length >= 32 && value.trim().length <= 4096;
}

export async function hmacSha256Base64Url(key: string, data: string | Uint8Array): Promise<string> {
	const cryptoKey = await crypto.subtle.importKey(
		"raw",
		new TextEncoder().encode(key),
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign"]
	);
	const input = typeof data === "string" ? new TextEncoder().encode(data) : data;
	const signature = await crypto.subtle.sign("HMAC", cryptoKey, input);
	return toBase64Url(new Uint8Array(signature));
}

export async function hmacSha256Hex(key: string, data: string | Uint8Array): Promise<string> {
	const cryptoKey = await crypto.subtle.importKey(
		"raw",
		new TextEncoder().encode(key),
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign"]
	);
	const input = typeof data === "string" ? new TextEncoder().encode(data) : data;
	const signature = await crypto.subtle.sign("HMAC", cryptoKey, input);
	return [...new Uint8Array(signature)].map(byte => byte.toString(16).padStart(2, "0")).join("");
}

export async function verifyHmacSignature(key: string, data: string | Uint8Array, supplied: string, encoding: "base64url" | "hex" = "base64url"): Promise<boolean> {
	if (typeof supplied !== "string" || !supplied) return false;
	try {
		const expected = encoding === "hex"
			? new TextEncoder().encode(await hmacSha256Hex(key, data))
			: new TextEncoder().encode(await hmacSha256Base64Url(key, data));
		const actual = new TextEncoder().encode(supplied);
		return constantTimeEqual(expected, actual);
	} catch {
		return false;
	}
}

export async function encryptSecret(plaintext: string, keyValue: unknown): Promise<string> {
	const raw = decodeKeyBytes(keyValue);
	if (!raw) throw new Error("A valid 32-byte credential encryption key is required");
	const iv = crypto.getRandomValues(new Uint8Array(12));
	const key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt"]);
	const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(plaintext));
	return `v1.${toBase64Url(iv)}.${toBase64Url(new Uint8Array(ciphertext))}`;
}

export async function decryptSecret(encoded: string, keyValue: unknown): Promise<string> {
	const raw = decodeKeyBytes(keyValue);
	if (!raw) throw new Error("A valid 32-byte credential encryption key is required");
	const parts = encoded.split(".");
	if (parts.length !== 3 || parts[0] !== "v1") throw new Error("Unsupported encrypted secret format");
	const iv = fromBase64Url(parts[1]);
	const ciphertext = fromBase64Url(parts[2]);
	if (iv.length !== 12 || ciphertext.length < 17) throw new Error("Invalid encrypted secret");
	const key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
	const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
	return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(plaintext);
}

export async function hashPassword(password: string): Promise<string> {
	const salt = crypto.getRandomValues(new Uint8Array(16));
	const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
	const bits = await crypto.subtle.deriveBits(
		{ name: "PBKDF2", hash: "SHA-256", salt, iterations: PASSWORD_ITERATIONS },
		key,
		PASSWORD_BYTES * 8
	);
	return `pbkdf2-sha256$${PASSWORD_ITERATIONS}$${toBase64Url(salt)}$${toBase64Url(new Uint8Array(bits))}`;
}

export async function verifyPassword(password: string, encoded: string): Promise<boolean> {
	const [algorithm, iterationsText, saltText, expectedText] = encoded.split("$");
	const iterations = Number(iterationsText);
	if (
		algorithm !== "pbkdf2-sha256" ||
		!Number.isInteger(iterations) ||
		iterations < 100_000 ||
		iterations > 1_000_000 ||
		!saltText ||
		!expectedText
	) return false;
	try {
		const salt = fromBase64Url(saltText);
		const expected = fromBase64Url(expectedText);
		const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
		const bits = await crypto.subtle.deriveBits(
			{ name: "PBKDF2", hash: "SHA-256", salt, iterations },
			key,
			expected.length * 8
		);
		return constantTimeEqual(new Uint8Array(bits), expected);
	} catch {
		return false;
	}
}

export function constantTimeEqual(left: Uint8Array, right: Uint8Array): boolean {
	if (left.length !== right.length) return false;
	let difference = 0;
	for (let i = 0; i < left.length; i++) difference |= left[i] ^ right[i];
	return difference === 0;
}

export function validEmail(value: unknown): value is string {
	return typeof value === "string" &&
		value.length <= 254 &&
		/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

export function validPassword(value: unknown): value is string {
	return typeof value === "string" &&
		value.length >= 12 &&
		value.length <= 128 &&
		!value.includes("\0");
}

/**
 * Returns a canonical http(s) origin, or null when the value is missing, malformed,
 * contains credentials/paths/query/fragments, or uses plain HTTP outside loopback.
 */
export function configuredAppOrigin(value: unknown): string | null {
	if (typeof value !== "string") return null;
	const trimmed = value.trim();
	if (!trimmed || trimmed.length > 2048) return null;
	try {
		const url = new URL(trimmed);
		if (url.username || url.password || url.search || url.hash) return null;
		if (url.pathname !== "/") return null;
		if (url.protocol !== "https:" && url.protocol !== "http:") return null;
		if (url.protocol === "http:") {
			const loopback = url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]";
			if (!loopback) return null;
		}
		return url.origin;
	} catch {
		return null;
	}
}

/**
 * Resolves the trusted base origin for emailed links. APP_ORIGIN is required.
 * If PUBLIC_APP_URL is set it must be valid and must match APP_ORIGIN.
 */
export function trustedEmailBaseUrl(env: Pick<Env, "APP_ORIGIN" | "PUBLIC_APP_URL">): string | null {
	const appOrigin = configuredAppOrigin(env.APP_ORIGIN);
	if (!appOrigin) return null;
	if (env.PUBLIC_APP_URL === undefined || env.PUBLIC_APP_URL === "") return appOrigin;
	const publicOrigin = configuredAppOrigin(env.PUBLIC_APP_URL);
	if (!publicOrigin || publicOrigin !== appOrigin) return null;
	return publicOrigin;
}

export type Permission =
	| "org:read"
	| "org:manage"
	| "members:read"
	| "members:manage"
	| "assess:create"
	| "assess:read"
	| "assess:manage"
	| "audit:read"
	| "chat:use";

export function can(role: Role, permission: Permission): boolean {
	const permissions: Record<Role, readonly string[]> = {
		owner: ["org:read", "org:manage", "members:read", "members:manage", "assess:create", "assess:read", "assess:manage", "audit:read", "chat:use"],
		admin: ["org:read", "org:manage", "members:read", "members:manage", "assess:create", "assess:read", "assess:manage", "audit:read", "chat:use"],
		analyst: ["org:read", "assess:create", "assess:read", "chat:use"],
		viewer: ["org:read", "assess:read"]
	};
	return permissions[role].includes(permission);
}

export function getCookie(request: Request, name: string): string | null {
	const cookie = request.headers.get("cookie");
	if (!cookie) return null;
	for (const part of cookie.split(";")) {
		const separator = part.indexOf("=");
		if (separator < 0 || part.slice(0, separator).trim() !== name) continue;
		try {
			return decodeURIComponent(part.slice(separator + 1).trim());
		} catch {
			return null;
		}
	}
	return null;
}
