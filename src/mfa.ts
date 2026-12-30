import { constantTimeEqual, randomToken, sha256, toBase64Url } from "./security";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const TOTP_DIGITS = 6;
const TOTP_PERIOD_SECONDS = 30;

export function base32Encode(bytes: Uint8Array): string {
	let bits = 0;
	let value = 0;
	let output = "";
	for (const byte of bytes) {
		value = (value << 8) | byte;
		bits += 8;
		while (bits >= 5) {
			output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
			bits -= 5;
		}
	}
	if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
	return output;
}

export function base32Decode(value: string): Uint8Array | null {
	const normalized = value.toUpperCase().replace(/=+$/g, "").replace(/\s+/g, "");
	if (!normalized || !/^[A-Z2-7]+$/.test(normalized)) return null;
	let bits = 0;
	let accumulator = 0;
	const bytes: number[] = [];
	for (const character of normalized) {
		const index = BASE32_ALPHABET.indexOf(character);
		if (index < 0) return null;
		accumulator = (accumulator << 5) | index;
		bits += 5;
		if (bits >= 8) {
			bytes.push((accumulator >>> (bits - 8)) & 255);
			bits -= 8;
		}
	}
	return new Uint8Array(bytes);
}

export function generateTotpSecret(): string {
	return base32Encode(crypto.getRandomValues(new Uint8Array(20)));
}

export function buildOtpAuthUri(issuer: string, accountName: string, secret: string): string {
	const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(accountName)}`;
	const parameters = new URLSearchParams({
		secret,
		issuer,
		algorithm: "SHA1",
		digits: String(TOTP_DIGITS),
		period: String(TOTP_PERIOD_SECONDS)
	});
	return `otpauth://totp/${label}?${parameters.toString()}`;
}

export async function totpCode(secret: string, step: number): Promise<string | null> {
	const keyBytes = base32Decode(secret);
	if (!keyBytes || keyBytes.length < 10) return null;
	const counter = new Uint8Array(8);
	const view = new DataView(counter.buffer);
	view.setBigUint64(0, BigInt(step));
	const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
	const signature = new Uint8Array(await crypto.subtle.sign("HMAC", key, counter));
	const offset = signature[signature.length - 1] & 0x0f;
	const binary = ((signature[offset] & 0x7f) << 24)
		| ((signature[offset + 1] & 0xff) << 16)
		| ((signature[offset + 2] & 0xff) << 8)
		| (signature[offset + 3] & 0xff);
	return String(binary % 10 ** TOTP_DIGITS).padStart(TOTP_DIGITS, "0");
}

export async function verifyTotp(secret: string, supplied: string, now = Math.floor(Date.now() / 1000)): Promise<{ valid: boolean; step: number }> {
	if (!/^\d{6}$/.test(supplied)) return { valid: false, step: 0 };
	const current = Math.floor(now / TOTP_PERIOD_SECONDS);
	for (const delta of [0, -1, 1]) {
		const step = current + delta;
		if (step < 0) continue;
		const expected = await totpCode(secret, step);
		if (!expected) return { valid: false, step: 0 };
		if (constantTimeEqual(new TextEncoder().encode(expected), new TextEncoder().encode(supplied))) {
			return { valid: true, step };
		}
	}
	return { valid: false, step: 0 };
}

export function normalizeRecoveryCode(value: unknown): string | null {
	if (typeof value !== "string") return null;
	const normalized = value.toUpperCase().replace(/[^A-Z0-9]/g, "");
	return normalized.length === 10 ? normalized : null;
}

export async function hashRecoveryCode(value: string): Promise<string> {
	return sha256(`agentguard-recovery-code\n${value}`);
}

export function generateRecoveryCodes(count = 10): string[] {
	const codes: string[] = [];
	for (let index = 0; index < count; index++) {
		const raw = toBase64Url(crypto.getRandomValues(new Uint8Array(8))).toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 10).padEnd(10, "A");
		codes.push(`${raw.slice(0, 5)}-${raw.slice(5)}`);
	}
	return codes;
}

export function randomMfaChallengeToken(): string {
	return randomToken(32);
}
