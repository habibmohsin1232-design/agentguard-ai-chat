import type { Role } from "./types";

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

export function can(role: Role, permission: "org:read" | "org:manage" | "members:read" | "members:manage" | "assess:create" | "assess:read" | "audit:read" | "chat:use"): boolean {
	const permissions: Record<Role, readonly string[]> = {
		owner: ["org:read", "org:manage", "members:read", "members:manage", "assess:create", "assess:read", "audit:read", "chat:use"],
		admin: ["org:read", "org:manage", "members:read", "members:manage", "assess:create", "assess:read", "audit:read", "chat:use"],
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
