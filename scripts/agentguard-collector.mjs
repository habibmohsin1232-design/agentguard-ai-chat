#!/usr/bin/env node
import { readFileSync } from "node:fs";

const secretKeys = new Set(["password", "secret", "token", "apiKey", "clientSecret", "privateKey", "credential"]);

function redact(value) {
  if (Array.isArray(value)) return value.map(redact);
  if (value && typeof value === "object") {
    const result = {};
    for (const [key, child] of Object.entries(value)) {
      result[key] = secretKeys.has(key) ? "[REDACTED]" : redact(child);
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