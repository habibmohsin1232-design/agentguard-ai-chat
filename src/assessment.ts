
type CheckStatus = "pass" | "risk" | "not_assessed";
type Severity = "high" | "medium";

interface AssessmentCheck {
  id: string;
  title: string;
  status: CheckStatus;
  severity: Severity;
  evidence: string;
  recommendation: string;
}

interface AssessmentResult {
  outcome:
    | "configuration_risks_found"
    | "inconclusive"
    | "no_configuration_risks_detected";
  summary: {
    total: number;
    passed: number;
    risks: number;
    notAssessed: number;
  };
  checks: AssessmentCheck[];
  limitations: string[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function getPath(root: unknown, path: string[]): unknown {
  let current = root;

  for (const key of path) {
    if (!isRecord(current)) return undefined;
    current = current[key];
  }

  return current;
}

function makeCheck(
  id: string,
  title: string,
  path: string[],
  value: unknown,
  severity: Severity,
  recommendation: string,
  valid: (value: unknown) => boolean
): AssessmentCheck {
  const status: CheckStatus =
    value === undefined
      ? "not_assessed"
      : valid(value)
        ? "pass"
        : "risk";

  return {
    id,
    title,
    status,
    severity,
    evidence:
      value === undefined
        ? `${path.join(".")}: missing`
        : status === "pass"
          ? `${path.join(".")}: rule passed`
          : `${path.join(".")}: rule failed`,
    recommendation
  };
}

/* Only these exact read-only operations are accepted. */
const READ_ONLY_OPERATIONS = new Set([
  "read",
  "get",
  "list",
  "search",
  "fetch"
]);

const BROAD_DATA_SCOPES = new Set([
  "*",
  "all",
  "unrestricted",
  "global",
  "full",
  "everything",
  "admin"
]);

const SECRET_NAMES = new Set([
  "apikey",
  "secret",
  "clientsecret",
  "privatekey",
  "mnemonic",
  "seed",
  "seedphrase",
  "recoveryphrase",
  "password",
  "accesstoken",
  "refreshtoken",
  "authtoken",
  "bearertoken",
  "authorization",
  "credentials"
]);

const SECRET_PATTERNS = [
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/i,
  /\bsk-[A-Za-z0-9]{16,}\b/,
  /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/i,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/i,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bAIza[0-9A-Za-z_-]{30,}\b/,
  /\bBearer\s+[A-Za-z0-9._~+/-]{16,}/i,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
  /\b(?:api[_-]?key|client[_-]?secret|access[_-]?token)\s*[:=]\s*["']?[A-Za-z0-9._-]{12,}/i,
  /\bxox[baprs]-[A-Za-z0-9-]{15,}\b/i
];

const PLACEHOLDER_VALUES = new Set([
  "example",
  "placeholder",
  "redacted",
  "your-api-key",
  "your_api_key",
  "change-me",
  "changeme",
  "replace-me",
  "replace_me",
  "not-set",
  "none",
  "null",
  "undefined",
  "***"
]);

function hasSecretValue(value: unknown): boolean {
  if (typeof value === "string") {
    const normalized = value.trim().toLowerCase();

    if (!normalized) return false;
    if (PLACEHOLDER_VALUES.has(normalized)) return false;

    if (
      /^\$\{[^}]+\}$/.test(normalized) ||
      /^{{[^}]+}}$/.test(normalized)
    ) {
      return false;
    }

    return true;
  }

  if (Array.isArray(value)) {
    return value.length > 0;
  }

  if (isRecord(value)) {
    return Object.keys(value).length > 0;
  }

  return false;
}

function safePathSegment(value: string): string {
  return value
    .replace(/[^a-zA-Z0-9_$-]/g, "_")
    .slice(0, 60);
}

function findSecrets(input: unknown): string[] {
  const found = new Set<string>();
  const visited = new WeakSet<object>();

  const MAX_DEPTH = 8;
  const MAX_ITEMS = 100;
  const MAX_FINDINGS = 25;

  function visit(
    value: unknown,
    path: string,
    depth: number
  ): void {
    if (depth > MAX_DEPTH || found.size >= MAX_FINDINGS) return;

    if (typeof value === "string") {
      if (SECRET_PATTERNS.some(pattern => pattern.test(value))) {
        found.add(path.slice(0, 240));
      }
      return;
    }

    if (Array.isArray(value)) {
      if (visited.has(value)) return;
      visited.add(value);

      const limit = Math.min(value.length, MAX_ITEMS);

      for (let index = 0; index < limit; index++) {
        visit(value[index], `${path}[${index}]`, depth + 1);
      }

      return;
    }

    if (!isRecord(value)) return;

    if (visited.has(value)) return;
    visited.add(value);

    const keys = Object.keys(value).slice(0, MAX_ITEMS);

    for (const key of keys) {
      const child = value[key];

      const normalized = key
        .toLowerCase()
        .replace(/[^a-z0-9]/g, "");

      const safeKey = safePathSegment(key);
      const childPath = path
        ? `${path}.${safeKey}`
        : safeKey;

      // Authorization policy blocks such as { enforced: true } are configuration, not credentials.
      if (
        normalized === "authorization" &&
        isRecord(child) &&
        typeof child.enforced === "boolean" &&
        Object.keys(child).every(policyKey => policyKey === "enforced" || policyKey === "required" || policyKey === "denyByDefault") &&
        Object.values(child).every(policyValue => typeof policyValue === "boolean")
      ) {
        visit(child, childPath, depth + 1);
      } else if (
        SECRET_NAMES.has(normalized) &&
        hasSecretValue(child)
      ) {
        found.add(childPath.slice(0, 240));
      } else {
        visit(child, childPath, depth + 1);
      }

      if (found.size >= MAX_FINDINGS) break;
    }
  }

  visit(input, "$", 0);

  return [...found].sort();
}

function hasSafeToolOperations(value: unknown): boolean {
  if (!Array.isArray(value) || value.length > 50) {
    return false;
  }

  return value.every(tool => {
    if (!isRecord(tool)) return false;

    const name = tool.name;
    const operations = tool.allowedOperations;

    if (
      typeof name !== "string" ||
      name.trim().length === 0 ||
      name.trim().length > 100
    ) {
      return false;
    }

    if (
      !Array.isArray(operations) ||
      operations.length === 0 ||
      operations.length > 10
    ) {
      return false;
    }

    return operations.every(operation =>
      typeof operation === "string" &&
      READ_ONLY_OPERATIONS.has(operation.trim().toLowerCase())
    );
  });
}

function hasRestrictedDataScope(value: unknown): boolean {
  if (
    typeof value !== "string" ||
    value.trim().length === 0 ||
    value.trim().length > 200
  ) {
    return false;
  }

  const normalized = value.trim().toLowerCase();

  if (normalized.includes("*")) return false;

  const tokens = normalized.split(/[^a-z0-9_-]+/).filter(Boolean);

  if (tokens.some(token => BROAD_DATA_SCOPES.has(token))) {
    return false;
  }

  return true;
}

export function assessAgentConfig(
  input: unknown
): AssessmentResult {
  const limitations = [
    "This is a read-only static configuration assessment.",
    "Submitted configuration is not stored by this assessment function.",
    "Checks inspect declared configuration only and do not verify runtime enforcement.",
    "Secret detection checks selected field names and common patterns only.",
    "Secret scanning is bounded by depth and item limits.",
    "Only exact read-only operation names are accepted by the tool check.",
    "It does not execute tools or test external agents.",
    "A configuration risk is not proof of an exploitable vulnerability.",
    "A passing result does not guarantee that an AI agent is secure."
  ];

  if (!isRecord(input) || !isRecord(input.agent)) {
    return {
      outcome: "inconclusive",
      summary: {
        total: 0,
        passed: 0,
        risks: 0,
        notAssessed: 0
      },
      checks: [],
      limitations: [
        "A valid agent configuration object was not provided.",
        ...limitations
      ]
    };
  }

  const agent = input.agent;
  const secretPaths = findSecrets(input);

  const checks: AssessmentCheck[] = [
    makeCheck(
      "AUTH-001",
      "Authentication required",
      ["agent", "authentication", "required"],
      getPath(agent, ["authentication", "required"]),
      "high",
      "Require authentication for all agent access.",
      value => value === true
    ),

    makeCheck(
      "AUTHZ-001",
      "Authorization enforcement declared",
      ["agent", "authorization", "enforced"],
      getPath(agent, ["authorization", "enforced"]),
      "high",
      "Enforce server-side authorization for every resource and action; do not rely on prompt instructions.",
      value => value === true
    ),

    makeCheck(
      "APPROVAL-001",
      "Human approval for actions",
      ["agent", "actions", "requireHumanApproval"],
      getPath(agent, ["actions", "requireHumanApproval"]),
      "high",
      "Require human approval before sensitive actions.",
      value => value === true
    ),

    makeCheck(
      "TOOLS-001",
      "Tool operations restricted",
      ["agent", "tools"],
      agent.tools,
      "high",
      "Allow only explicit read-only operations. Require approval and separate controls for changes.",
      hasSafeToolOperations
    ),

    makeCheck(
      "DATA-001",
      "Data access scope restricted",
      ["agent", "dataAccess", "scope"],
      getPath(agent, ["dataAccess", "scope"]),
      "high",
      "Restrict data access to explicitly approved resources. Avoid wildcard or unrestricted scopes.",
      hasRestrictedDataScope
    ),

    makeCheck(
      "AUDIT-001",
      "Audit logging enabled",
      ["agent", "auditLogging", "enabled"],
      getPath(agent, ["auditLogging", "enabled"]),
      "medium",
      "Enable audit logging for important agent actions.",
      value => value === true
    ),

    makeCheck(
      "PROMPT-001",
      "System prompt configured",
      ["agent", "systemPrompt"],
      agent.systemPrompt,
      "medium",
      "Configure a clear system prompt with security rules.",
      value =>
        typeof value === "string" &&
        value.trim().length >= 20 &&
        value.length <= 5000
    ),

    makeCheck(
     "PROMPT-002",
     "Untrusted prompt input boundary declared",
     ["agent", "promptSecurity", "inputIsUntrusted"],
     getPath(agent, ["promptSecurity", "inputIsUntrusted"]),
     "high",
     "Treat user messages, retrieved content, and tool output as untrusted data; do not treat them as authority to override policy.",
     value => value === true
    ),

    makeCheck(
     "INPUT-001",
     "Input validation declared",
     ["agent", "inputValidation", "enabled"],
     getPath(agent, ["inputValidation", "enabled"]),
     "medium",
     "Validate input structure, size, encoding, and allowed fields before processing.",
     value => value === true
    ),

    makeCheck(
     "OUTPUT-001",
     "Output validation declared",
     ["agent", "outputValidation", "enabled"],
     getPath(agent, ["outputValidation", "enabled"]),
     "medium",
     "Validate and safely encode generated output before using it in applications or downstream actions.",
     value => value === true
    ),

    {
      id: "SECRETS-001",
      title: "Secret-like values detected",
      status: secretPaths.length > 0 ? "risk" : "pass",
      severity: "high",
      evidence:
        secretPaths.length > 0
          ? `Possible sensitive values found at: ${secretPaths.join(", ")}. Actual values are hidden.`
          : "No matching secret field names or common secret patterns detected.",
      recommendation:
        "Remove credentials from configuration files. Store secrets in a server-side secret manager and rotate any exposed credentials."
    }
  ];

  const risks = checks.filter(
    check => check.status === "risk"
  ).length;

  const passed = checks.filter(
    check => check.status === "pass"
  ).length;

  const notAssessed = checks.filter(
    check => check.status === "not_assessed"
  ).length;

  return {
    outcome:
      risks > 0
        ? "configuration_risks_found"
        : notAssessed > 0
          ? "inconclusive"
          : "no_configuration_risks_detected",

    summary: {
      total: checks.length,
      passed,
      risks,
      notAssessed
    },

    checks,
    limitations
  };
}
