# OWASP Top 10 for Agentic Applications 2026 — AgentGuard assessment mapping

This document maps the read-only static configuration checks in `src/assessment.ts` to the OWASP Top 10 for Agentic Applications 2026. AgentGuard performs a read-only static configuration assessment. It does not execute tools, contact external systems, or provide runtime protection.

Source of checks: `src/assessment.ts`, function `assessAgentConfig`, lines 340-475. Tests: `test/assessment.test.ts`.

Coverage status values:
- `IMPLEMENTED`: a deterministic static check exists for a directly declared configuration field.
- `PARTIAL`: a related check exists, but it covers only a small part of the risk.
- `NOT_ASSESSED`: no check exists for the risk.
- `OUT_OF_SCOPE`: the risk cannot be assessed from a submitted configuration by this platform.

## ASI01 — Agent Goal Hijack

- Relevant checks: `PROMPT-001` (system prompt configured), `PROMPT-002` (untrusted prompt input boundary declared).
- Evidence/source: `src/assessment.ts` lines 411-433; `agent.systemPrompt`, `agent.promptSecurity.inputIsUntrusted`.
- Coverage status: `PARTIAL`.
- Cannot verify: runtime prompt injection success, model behavior, guardrail effectiveness, or whether untrusted content actually reaches the model.
- Future coverage: schema checks for explicit goal/instruction source allowlists and untrusted-content delimiters, if those fields are added to the configuration schema.

## ASI02 — Tool Misuse & Exploitation

- Relevant checks: `TOOLS-001` (tool operations restricted), `APPROVAL-001` (human approval for actions), `AUTHZ-001` (authorization enforcement declared).
- Evidence/source: `src/assessment.ts` lines 356-380; `agent.tools`, `agent.actions.requireHumanApproval`, `agent.authorization.enforced`.
- Coverage status: `PARTIAL`.
- Cannot verify: runtime tool invocation, actual parameter validation, sandboxing, rate limits, or whether approval is enforced outside the declared configuration.
- Future coverage: checks for declared tool allowlists, parameter schemas, sandbox settings, and approval thresholds, if those fields are added.

## ASI03 — Identity & Privilege Abuse

- Relevant checks: `AUTH-001` (authentication required), `AUTHZ-001` (authorization enforcement declared), `DATA-001` (data access scope restricted), `SECRETS-001` (secret-like values detected).
- Evidence/source: `src/assessment.ts` lines 351-355, 356-360, 391-398, 454-466.
- Coverage status: `PARTIAL`.
- Cannot verify: runtime identity provider behavior, token handling, privilege escalation paths, or actual data access decisions.
- Future coverage: checks for declared identity source, role model, and least-privilege data scopes, if those fields are added.

## ASI04 — Agentic Supply Chain Vulnerabilities

- Relevant checks: none.
- Evidence/source: no supply-chain fields are inspected by `assessAgentConfig`.
- Coverage status: `NOT_ASSESSED`.
- Cannot verify: dependency versions, model provenance, plugin integrity, or build artifacts from a configuration object.
- Future coverage: add static checks only if the submitted configuration includes dependency, plugin, or model inventory with verifiable fields.

## ASI05 — Unexpected Code Execution (RCE)

- Relevant checks: `TOOLS-001` (tool operations restricted), `INPUT-001` (input validation declared), `OUTPUT-001` (output validation declared).
- Evidence/source: `src/assessment.ts` lines 381-390, 434-453; `agent.tools`, `agent.inputValidation.enabled`, `agent.outputValidation.enabled`.
- Coverage status: `PARTIAL`.
- Cannot verify: actual code execution paths, sandbox boundaries, or runtime validation behavior.
- Future coverage: checks for declared execution sandbox and input/output encoding settings, if those fields are added.

## ASI06 — Memory & Context Poisoning

- Relevant checks: `PROMPT-002` (untrusted prompt input boundary declared), `INPUT-001` (input validation declared), `OUTPUT-001` (output validation declared).
- Evidence/source: `src/assessment.ts` lines 424-453.
- Coverage status: `PARTIAL`.
- Cannot verify: memory stores, retrieval pipelines, context window contents, or poisoning at runtime.
- Future coverage: add checks only for explicitly declared memory/retrieval configuration fields.

## ASI07 — Insecure Inter-Agent Communication

- Relevant checks: none.
- Evidence/source: no inter-agent communication fields are inspected by `assessAgentConfig`.
- Coverage status: `OUT_OF_SCOPE` for the current single-agent configuration schema.
- Cannot verify: network boundaries, message signing, or multi-agent trust from one agent configuration.
- Future coverage: add checks if the configuration schema expands to describe agent-to-agent communication.

## ASI08 — Cascading Failures

- Relevant checks: none.
- Evidence/source: no resilience or dependency fields are inspected by `assessAgentConfig`.
- Coverage status: `NOT_ASSESSED`.
- Cannot verify: retry storms, timeout behavior, circuit breakers, or failure propagation.
- Future coverage: add static checks for declared timeout, retry, and circuit-breaker settings, if those fields are added.

## ASI09 — Human-Agent Trust Exploitation

- Relevant checks: `APPROVAL-001` (human approval for actions), `AUDIT-001` (audit logging enabled), `PROMPT-001` (system prompt configured).
- Evidence/source: `src/assessment.ts` lines 371-380, 401-410, 411-423.
- Coverage status: `PARTIAL`.
- Cannot verify: user-facing explanations, confirmation quality, or whether humans can distinguish agent output from trusted system output.
- Future coverage: add checks for declared confirmation UX and output labeling fields, if those fields are added.

## ASI10 — Rogue Agents

- Relevant checks: `AUTH-001` (authentication required), `AUTHZ-001` (authorization enforcement declared), `AUDIT-001` (audit logging enabled), `APPROVAL-001` (human approval for actions).
- Evidence/source: `src/assessment.ts` lines 351-380, 401-410.
- Coverage status: `PARTIAL`.
- Cannot verify: runtime agent identity, behavior drift, anomaly detection, or containment at runtime.
- Future coverage: add static checks for declared agent identity, scope, and kill-switch settings, if those fields are added.

## Summary

| Risk | Status | Main checks |
| --- | --- | --- |
| ASI01 | PARTIAL | PROMPT-001, PROMPT-002 |
| ASI02 | PARTIAL | TOOLS-001, APPROVAL-001, AUTHZ-001 |
| ASI03 | PARTIAL | AUTH-001, AUTHZ-001, DATA-001, SECRETS-001 |
| ASI04 | NOT_ASSESSED | none |
| ASI05 | PARTIAL | TOOLS-001, INPUT-001, OUTPUT-001 |
| ASI06 | PARTIAL | PROMPT-002, INPUT-001, OUTPUT-001 |
| ASI07 | OUT_OF_SCOPE | none |
| ASI08 | NOT_ASSESSED | none |
| ASI09 | PARTIAL | APPROVAL-001, AUDIT-001, PROMPT-001 |
| ASI10 | PARTIAL | AUTH-001, AUTHZ-001, AUDIT-001, APPROVAL-001 |

No new assessment checks were added in this pass. The existing checks can only inspect declared configuration fields and cannot prove runtime enforcement, exploitability, or full OWASP coverage.
