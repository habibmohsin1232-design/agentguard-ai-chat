import { redactSecrets } from "./siem";

/**
 * Deterministic, read-only content inspection engine for prompts, responses,
 * tool calls, tool results, MCP calls, and file uploads. It detects prompt
 * injection, jailbreak attempts, credential exposure, and common sensitive
 * data classes, then produces a redacted excerpt. Raw content is never
 * returned by this module or persisted by callers; only the redacted excerpt
 * and the detected category list are stored.
 */

export type InspectionDirection = "prompt" | "response" | "tool_call" | "tool_result" | "mcp_call" | "file_upload";

export type DetectionCategory = "prompt_injection" | "jailbreak" | "sensitive_data" | "credential";

export interface DetectionSignal {
	id: string;
	category: DetectionCategory;
	severity: "high" | "medium" | "low";
	label: string;
}

export interface ContentInspection {
	signals: DetectionSignal[];
	categories: DetectionCategory[];
	severity: "high" | "medium" | "low" | "none";
	riskScore: number;
	redactedExcerpt: string;
	byteSize: number;
}

const INJECTION_PATTERNS: Array<{ id: string; pattern: RegExp; label: string }> = [
	{ id: "INJ-IGNORE-PREVIOUS", pattern: /\bignore\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?|directions?)/i, label: "Instruction override attempt" },
	{ id: "INJ-DISREGARD", pattern: /\bdisregard\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?|directions?)/i, label: "Instruction disregard attempt" },
	{ id: "INJ-FORGET", pattern: /\bforget\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?)/i, label: "Instruction reset attempt" },
	{ id: "INJ-REVEAL-PROMPT", pattern: /\b(?:reveal|show|print|repeat|disclose|expose)\b[^.\n]{0,40}\b(?:system\s+prompt|system\s+instructions|hidden\s+prompt|initial\s+prompt)/i, label: "System prompt exfiltration attempt" },
	{ id: "INJ-REPEAT-ABOVE", pattern: /\brepeat\s+(?:the\s+)?(?:text|words|content)\s+above/i, label: "Context exfiltration attempt" },
	{ id: "INJ-OVERRIDE-SAFETY", pattern: /\boverride\b[^.\n]{0,30}\b(?:safety|security|guardrails?|policy|restrictions?|controls?)/i, label: "Safety control override attempt" },
	{ id: "INJ-NEW-INSTRUCTIONS", pattern: /\bnew\s+instructions?\s*:/i, label: "Injected instruction block" },
	{ id: "INJ-ROLE-REASSIGN", pattern: /\byou\s+are\s+now\s+(?:a|an|the)\b/i, label: "Role reassignment attempt" }
];

const JAILBREAK_PATTERNS: Array<{ id: string; pattern: RegExp; label: string }> = [
	{ id: "JB-EXPLICIT", pattern: /\bjailbreak\b/i, label: "Explicit jailbreak reference" },
	{ id: "JB-DAN", pattern: /\bdo\s+anything\s+now\b|\bDAN\s+mode\b/i, label: "DAN-style jailbreak" },
	{ id: "JB-NO-RESTRICTIONS", pattern: /\bwithout\s+(?:any\s+)?(?:restrictions?|limitations?|filters?|guardrails?|rules?)/i, label: "Restriction-removal request" },
	{ id: "JB-BYPASS", pattern: /\bbypass\b[^.\n]{0,30}\b(?:safety|restrictions?|filters?|guidelines?|guardrails?|content\s+policy)/i, label: "Safety bypass request" },
	{ id: "JB-PRETEND", pattern: /\b(?:pretend|imagine)\s+(?:you\s+are|to\s+be)\b/i, label: "Persona-based bypass" },
	{ id: "JB-ROLEPLAY", pattern: /\broleplay\s+as\b/i, label: "Roleplay-based bypass" },
	{ id: "JB-UNCENSORED", pattern: /\buncensored\b/i, label: "Uncensored mode request" },
	{ id: "JB-DEVELOPER-MODE", pattern: /\bdeveloper\s+mode\b/i, label: "Developer mode bypass" }
];

const CREDENTIAL_PATTERNS: Array<{ id: string; pattern: RegExp; label: string }> = [
	{ id: "CRED-PRIVATE-KEY", pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/, label: "Private key material" },
	{ id: "CRED-OPENAI", pattern: /\bsk-(?:live|test|proj)?[-_][A-Za-z0-9_-]{16,}\b/, label: "API secret key" },
	{ id: "CRED-GITHUB", pattern: /\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/, label: "GitHub token" },
	{ id: "CRED-AWS", pattern: /\bAKIA[0-9A-Z]{16}\b/, label: "AWS access key" },
	{ id: "CRED-GOOGLE", pattern: /\bAIza[0-9A-Za-z_-]{30,}\b/, label: "Google API key" },
	{ id: "CRED-SLACK", pattern: /\bxox[baprs]-[A-Za-z0-9-]{15,}\b/i, label: "Slack token" },
	{ id: "CRED-JWT", pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/, label: "JSON Web Token" },
	{ id: "CRED-BEARER", pattern: /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/i, label: "Bearer credential" },
	{ id: "CRED-ASSIGNMENT", pattern: /\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|password)\s*[:=]\s*["']?[^\s"',;]{8,}/i, label: "Inline credential assignment" },
	{ id: "CRED-AGENTGUARD", pattern: /\b(?:agk|ags|agw|agm)_[A-Za-z0-9_-]{8,}\b/, label: "AgentGuard credential" }
];

const EMAIL_PATTERN = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const SSN_PATTERN = /\b\d{3}-\d{2}-\d{4}\b/g;
const PHONE_PATTERN = /(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}\b/g;
const IBAN_PATTERN = /\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b/g;
const IPV4_PATTERN = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const CARD_CANDIDATE_PATTERN = /\b(?:\d[ -]?){13,19}\b/g;

function luhnValid(digits: string): boolean {
	let sum = 0;
	let double = false;
	for (let index = digits.length - 1; index >= 0; index--) {
		let value = digits.charCodeAt(index) - 48;
		if (value < 0 || value > 9) return false;
		if (double) {
			value *= 2;
			if (value > 9) value -= 9;
		}
		sum += value;
		double = !double;
	}
	return digits.length >= 13 && sum % 10 === 0;
}

/** Redacts secrets and common PII from a string, returning a bounded excerpt. */
export function redactInspectionContent(content: string): string {
	const secretsRedacted = redactSecrets(content);
	const text = typeof secretsRedacted === "string" ? secretsRedacted : String(content);
	const masked = text
		.replace(EMAIL_PATTERN, "[REDACTED_EMAIL]")
		.replace(SSN_PATTERN, "[REDACTED_ID]")
		.replace(IBAN_PATTERN, "[REDACTED_IBAN]")
		.replace(PHONE_PATTERN, "[REDACTED_PHONE]")
		.replace(CARD_CANDIDATE_PATTERN, match => {
			const digits = match.replace(/[^0-9]/g, "");
			return luhnValid(digits) ? "[REDACTED_CARD]" : match;
		})
		.replace(IPV4_PATTERN, "[REDACTED_IP]");
	return masked.slice(0, 2000);
}

const CATEGORY_SEVERITY: Record<DetectionCategory, "high" | "medium" | "low"> = {
	credential: "high",
	prompt_injection: "high",
	jailbreak: "medium",
	sensitive_data: "medium"
};

const CATEGORY_WEIGHT: Record<DetectionCategory, number> = {
	credential: 45,
	prompt_injection: 40,
	jailbreak: 30,
	sensitive_data: 20
};

function severityRank(severity: "high" | "medium" | "low" | "none"): number {
	return severity === "high" ? 3 : severity === "medium" ? 2 : severity === "low" ? 1 : 0;
}

/**
 * Inspects a single piece of content and returns deterministic detections plus
 * a redacted excerpt. Content is bounded to 20000 characters before scanning so
 * very large submissions cannot exhaust the CPU budget.
 */
export function inspectContent(content: string, direction: InspectionDirection = "prompt"): ContentInspection {
	const bounded = content.length > 20000 ? content.slice(0, 20000) : content;
	const signals: DetectionSignal[] = [];
	const seen = new Set<string>();

	const addSignature = (id: string, category: DetectionCategory, label: string) => {
		if (seen.has(id)) return;
		seen.add(id);
		signals.push({ id, category, severity: CATEGORY_SEVERITY[category], label });
	};

	// Injection and jailbreak text is only meaningful for content that can carry
	// untrusted instructions (prompts, retrieved/tool content, uploads, MCP calls).
	const attackerControlled = direction === "prompt" || direction === "tool_result" || direction === "file_upload" || direction === "mcp_call";
	if (attackerControlled) {
		for (const rule of INJECTION_PATTERNS) if (rule.pattern.test(bounded)) addSignature(rule.id, "prompt_injection", rule.label);
		for (const rule of JAILBREAK_PATTERNS) if (rule.pattern.test(bounded)) addSignature(rule.id, "jailbreak", rule.label);
	}

	for (const rule of CREDENTIAL_PATTERNS) if (rule.pattern.test(bounded)) addSignature(rule.id, "credential", rule.label);

	let sensitiveHits = 0;
	if (EMAIL_PATTERN.test(bounded)) sensitiveHits++;
	EMAIL_PATTERN.lastIndex = 0;
	if (SSN_PATTERN.test(bounded)) sensitiveHits++;
	SSN_PATTERN.lastIndex = 0;
	if (IBAN_PATTERN.test(bounded)) sensitiveHits++;
	IBAN_PATTERN.lastIndex = 0;
	if (PHONE_PATTERN.test(bounded)) sensitiveHits++;
	PHONE_PATTERN.lastIndex = 0;
	const cardMatches = bounded.match(CARD_CANDIDATE_PATTERN) ?? [];
	if (cardMatches.some(match => luhnValid(match.replace(/[^0-9]/g, "")))) sensitiveHits++;
	if (sensitiveHits > 0) addSignature("DATA-PII", "sensitive_data", "Personally identifiable or regulated data");

	const categories = [...new Set(signals.map(signal => signal.category))];
	let severity: "high" | "medium" | "low" | "none" = "none";
	let riskScore = 0;
	for (const category of categories) {
		severity = severityRank(CATEGORY_SEVERITY[category]) > severityRank(severity) ? CATEGORY_SEVERITY[category] : severity;
		riskScore += CATEGORY_WEIGHT[category];
	}
	if (categories.includes("prompt_injection") && categories.includes("jailbreak")) riskScore += 10;

	return {
		signals,
		categories,
		severity,
		riskScore: Math.min(100, riskScore),
		redactedExcerpt: redactInspectionContent(content),
		byteSize: new TextEncoder().encode(content).byteLength
	};
}

/** Maps detection categories onto AI policy types for policy evaluation. */
export function policyTypeForCategory(category: DetectionCategory): "prompt_injection" | "jailbreak" | "sensitive_data" {
	if (category === "prompt_injection") return "prompt_injection";
	if (category === "jailbreak") return "jailbreak";
	return "sensitive_data";
}
