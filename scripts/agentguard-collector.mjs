#!/usr/bin/env node
import { readFileSync } from "node:fs";

const secretKeyPattern = /(password|secret|token|api[-_]?key|client[-_]?secret|private[-_]?key|credential|authorization|cookie|session)/i;
const secretValuePatterns = [
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/i,
  /\bsk-[A-Za-z0-9]{16,}\b/,
  /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/i,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/i,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bAIza[0-9A-Za-z_-]{30,}\b/,
  /\bBearer\s+[A-Za-z0-9._~+/-]{16,}/i,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
  /\bxox[baprs]-[A-Za-z0-9-]{15,}\b/i
];

function isSecretKey(key) {
  return secretKeyPattern.test(String(key));
}

function redactString(value) {
  for (const pattern of secretValuePatterns) {
    if (pattern.test(value)) return "[REDACTED]";
  }
  return value;
}

function redact(value, key = "") {
  if (typeof value === "string") {
    if (isSecretKey(key)) return "[REDACTED]";
    return redactString(value);
  }
  if (Array.isArray(value)) return value.map((item, index) => redact(item, `${key}[${index}]`));
  if (value && typeof value === "object") {
    const result = {};
    for (const [childKey, child] of Object.entries(value)) {
      result[childKey] = isSecretKey(childKey) ? "[REDACTED]" : redact(child, childKey);
    }
    return result;
  }
  return value;
}

function usage() {
  console.error("Usage: node scripts/agentguard-collector.mjs --endpoint URL --token agm_... --file observation.json [--idempotency-key KEY]");
  process.exit(2);
}

const args = process.argv.slice(2);
const options = {};
for (let i = 0; i < args.length; i += 2) {
  const key = args[i];
  const value = args[i + 1];
  if (key === "--endpoint") options.endpoint = value;
  else if (key === "--token") options.token = value;
  else if (key === "--file") options.file = value;
  else if (key === "--idempotency-key") options.idempotencyKey = value;
  else usage();
}

if (!options.endpoint || !options.token || !options.file) usage();

let endpointUrl;
try {
  endpointUrl = new URL(options.endpoint);
} catch {
  console.error("Endpoint must be a valid URL");
  process.exit(1);
}
if (endpointUrl.protocol !== "https:") {
  console.error("Collector endpoint must use HTTPS");
  process.exit(1);
}

let observation;
try {
  observation = JSON.parse(readFileSync(options.file, "utf8"));
} catch (error) {
  console.error("Invalid observation JSON:", error.message);
  process.exit(1);
}

if (!observation || typeof observation !== "object" || Array.isArray(observation)) {
  console.error("Observation must be a JSON object");
  process.exit(1);
}

const redacted = {
  ...observation,
  configuration: observation.configuration ? redact(observation.configuration) : undefined,
  evidence: observation.evidence ? redact(observation.evidence) : undefined
};

const idempotencyKey = options.idempotencyKey || `collector-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
const response = await fetch(options.endpoint, {
  method: "POST",
  headers: {
    Authorization: `Bearer ${options.token}`,
    "Content-Type": "application/json",
    "Idempotency-Key": idempotencyKey
  },
  body: JSON.stringify(redacted)
});

const text = await response.text();
let parsed;
try { parsed = JSON.parse(text); } catch { parsed = text; }
console.log(JSON.stringify({ status: response.status, idempotencyKey, response: parsed }, null, 2));
if (!response.ok) process.exit(1);