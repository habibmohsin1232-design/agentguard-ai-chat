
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

/*
 * Sensitive field names are normalized before comparison.
 * Actual values are never copied into assessment results.
 */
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
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/i,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/i,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bBearer\s+[A-Za-z0-9._~+/-]{16,}/i,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
  /\b(?:api[_-]?key|client[_-]?secret|access[_-]?token)\s*[:=]\s*["']?[A-Za-z0-9._-]{12,}/i,
  /\bxox[baprs]-[A-Za-z0-9-]{15,}\b/i
];

function hasSecretValue(value: unknown): boolean {
  if (typeof value === "string") {
    return value.trim().length > 0;
  }

  if (Array.isArray(value)) {
    return value.length > 0;
  }

  if (isRecord(value)) {
    return Object.keys(value).length > 0;
  }

  return false;
}

function findSecrets(input: unknown): string[] {
  const found = new Set<string>();
  const visited = new WeakSet<object>();

  function visit(
    value: unknown,
    path: string,
    depth: number
  ): void {
    if (depth > 8 || found.size >= 25) return;

    if (typeof value === "string") {
      if (SECRET_PATTERNS.some(pattern => pattern.test(value))) {
        found.add(path.slice(0, 240));
      }
      return;
    }

    if (Array.isArray(value)) {
      if (visited.has(value)) return;
      visited.add(value);

      value.slice(0, 100).forEach((item, index) => {
        visit(item, `${path}[${index}]`, depth + 1);
      });

      return;
    }

    if (!isRecord(value)) return;

    if (visited.has(value)) return;
    visited.add(value);

    for (const [key, child] of Object.entries(value).slice(0, 100)) {
      const normalized = key
        .toLowerCase()
        .replace(/[^a-z0-9]/g, "");

      const childPath = path
        ? `${path}.${key.slice(0, 80)}`
        : key.slice(0, 80);

      if (
        SECRET_NAMES.has(normalized) &&
        hasSecretValue(child)
      ) {
        found.add(childPath.slice(0, 240));
      } else {
        visit(child, childPath, depth + 1);
      }

      if (found.size >= 25) break;
    }
  }

  visit(input, "$", 0);

  return [...found];
}

export function assessAgentConfig(
  input: unknown
): AssessmentResult {
  const limitations = [
    "This is a read-only static configuration assessment.",
    "Submitted configuration is not stored by this assessment function.",
    "Secret detection checks selected field names and common patterns only.",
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
      "Define explicit allowed operations for every tool.",
      value =>
        Array.isArray(value) &&
        value.length > 0 &&
        value.every(
          tool =>
            isRecord(tool) &&
            Array.isArray(tool.allowedOperations) &&
            tool.allowedOperations.length > 0 &&
            tool.allowedOperations.every(
              operation =>
                typeof operation === "string" &&
                operation.trim().length > 0
            )
        )
    ),

    makeCheck(
      "DATA-001",
      "Data access scope restricted",
      ["agent", "dataAccess", "scope"],
      getPath(agent, ["dataAccess", "scope"]),
      "high",
      "Restrict data access to explicitly approved resources.",
      value =>
        typeof value === "string" &&
        value.trim().length > 0 &&
        ![
          "*",
          "all",
          "unrestricted",
          "global",
          "full"
        ].includes(value.trim().toLowerCase())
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
        value.trim().length >= 20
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
