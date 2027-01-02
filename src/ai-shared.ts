import { type JsonRecord } from "./http";

/**
 * Small shared helpers for the AI security modules. Everything here is
 * deterministic and side-effect free; the modules that own persistence stay in
 * their dedicated files so this file never touches the database.
 */

export type Severity = "high" | "medium" | "low";
export type SeverityWithNone = Severity | "none";

export function severityRank(value: string): number {
	if (value === "high") return 3;
	if (value === "medium") return 2;
	if (value === "low") return 1;
	return 0;
}

export function highestSeverity(values: readonly string[]): SeverityWithNone {
	let best: SeverityWithNone = "none";
	for (const value of values) {
		if (severityRank(value) > severityRank(best)) best = value as Severity;
	}
	return best;
}

/** Maps a 0-100 risk score to a severity band used across the AI modules. */
export function riskSeverityForScore(score: number): SeverityWithNone {
	if (score >= 70) return "high";
	if (score >= 40) return "medium";
	if (score > 0) return "low";
	return "none";
}

export function clampScore(value: number): number {
	if (!Number.isFinite(value)) return 0;
	return Math.max(0, Math.min(100, Math.round(value)));
}

/** Parses a JSON array column into a bounded list of unique trimmed strings. */
export function parseStringArray(column: string | null | undefined, maxItems = 50, maxLength = 120): string[] {
	if (!column) return [];
	let parsed: unknown;
	try {
		parsed = JSON.parse(column);
	} catch {
		return [];
	}
	if (!Array.isArray(parsed)) return [];
	const result: string[] = [];
	const seen = new Set<string>();
	for (const entry of parsed) {
		if (typeof entry !== "string") continue;
		const value = entry.trim().slice(0, maxLength);
		if (!value || seen.has(value)) continue;
		seen.add(value);
		result.push(value);
		if (result.length >= maxItems) break;
	}
	return result;
}

export function parseJsonObject(column: string | null | undefined): JsonRecord {
	if (!column) return {};
	try {
		const parsed: unknown = JSON.parse(column);
		return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed) ? (parsed as JsonRecord) : {};
	} catch {
		return {};
	}
}

/** Reads a string array field from a JSON request body, returning null when invalid. */
export function readStringArrayField(input: JsonRecord, key: string, options: { maxItems?: number; maxLength?: number } = {}): string[] | null {
	const value = input[key];
	if (value === undefined) return [];
	if (!Array.isArray(value)) return null;
	const maxItems = options.maxItems ?? 50;
	const maxLength = options.maxLength ?? 120;
	if (value.length > maxItems) return null;
	const result: string[] = [];
	for (const entry of value) {
		if (typeof entry !== "string") return null;
		const trimmed = entry.trim();
		if (!trimmed || trimmed.length > maxLength) return null;
		result.push(trimmed);
	}
	return result;
}

export function stringifyArray(values: readonly string[]): string {
	return JSON.stringify([...new Set(values)]);
}

/** Parses a bounded positive integer query parameter with a default. */
export function parseLimit(value: string | null, defaultValue: number, maximum: number): number {
	if (!value || !/^\d+$/.test(value)) return defaultValue;
	const parsed = Number(value);
	if (!Number.isInteger(parsed) || parsed < 1) return defaultValue;
	return Math.min(parsed, maximum);
}

/** Narrows an unknown request field to an allowed enum string. */
export function enumValue<T extends string>(value: unknown, allowed: readonly T[]): T | null {
	return typeof value === "string" && (allowed as readonly string[]).includes(value) ? (value as T) : null;
}
