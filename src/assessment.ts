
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

function check(
  id: string,
  title: string,
  path: string[],
  value: unknown,
  severity: Severity,
  recommendation: string,
  valid: (value: unknown) => boolean
): AssessmentCheck {
  const status: CheckStatus =
    value === undefined ? "not_assessed" : valid(value) ? "pass" : "risk";

  return {
    id,
    title,
    status,
    severity,
    evidence: `${path.join(".")}: ${
      value === undefined ? "missing" : JSON.stringify(value)
    }`,
    recommendation
  };
}

export function assessAgentConfig(input: unknown) {
  if (!isRecord(input) || !isRecord(input.agent)) {
    return {
      outcome: "inconclusive",
      summary: "Agent configuration is missing or invalid.",
      checks: [],
      limitations: ["A valid agent object was not provided."]
    };
  }

  const agent = input.agent;

  const checks: AssessmentCheck[] = [
    check(
      "AUTH-001",
      "Authentication required",
      ["agent", "authentication", "required"],
      getPath(agent, ["authentication", "required"]),
      "high",
      "Require authentication for agent access.",
      value => value === true
    ),
    check(
      "APPROVAL-001",
      "Human approval for actions",
      ["agent", "actions", "requireHumanApproval"],
      getPath(agent, ["actions", "requireHumanApproval"]),
      "high",
      "Require human approval before sensitive actions.",
      value => value === true
    ),
    check(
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
    check(
      "DATA-001",
      "Data access scope restricted",
      ["agent", "dataAccess", "scope"],
      getPath(agent, ["dataAccess", "scope"]),
      "high",
      "Restrict data access to explicitly approved resources.",
      value =>
        typeof value === "string" &&
        value.trim().length > 0 &&
        !["*", "all", "unrestricted"].includes(value.trim().toLowerCase())
    ),
    check(
      "AUDIT-001",
      "Audit logging enabled",
      ["agent", "auditLogging", "enabled"],
      getPath(agent, ["auditLogging", "enabled"]),
      "medium",
      "Enable audit logging for important agent actions.",
      value => value === true
    ),
    check(
      "PROMPT-001",
      "System prompt configured",
      ["agent", "systemPrompt"],
      agent.systemPrompt,
      "medium",
      "Configure a clear system prompt and security rules.",
      value => typeof value === "string" && value.trim().length >= 20
    )
  ];

  const risks = checks.filter(item => item.status === "risk").length;
  const unassessed = checks.filter(
    item => item.status === "not_assessed"
  ).length;

  return {
    outcome:
      risks > 0
        ? "configuration_risks_found"
        : unassessed > 0
        ? "inconclusive"
        : "no_configuration_risks_detected",
    summary: {
      total: checks.length,
      passed: checks.filter(item => item.status === "pass").length,
      risks,
      notAssessed: unassessed
    },
    checks,
    limitations: [
      "This is a read-only static configuration assessment.",
      "It does not execute tools or test a live agent.",
      "A configuration risk is not proof of an exploitable vulnerability."
    ]
  };
}
