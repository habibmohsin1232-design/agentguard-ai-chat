# AgentGuard Global — Architecture v1

Status: Draft
Version: 1.0

## 1. Purpose
AgentGuard Global is a security assessment platform for AI agents and their supporting applications. It identifies security weaknesses using deterministic checks and evidence-backed analysis.

## 2. Initial Scope
The first release is a read-only assessment system.
- Accept sanitized configuration and policy documents supplied by the customer.
- Validate file type, size, structure, and content before analysis.
- Run deterministic security checks.
- Produce findings with evidence, severity, confidence, and remediation guidance.
- Use AI only to explain verified results and help write reports.

The first release must not probe public websites, call customer APIs, execute agent tools, change customer settings, or perform intrusive tests.

## 3. High-Level Architecture
- Frontend: responsive AgentGuard dashboard served as static assets.
- API: Cloudflare Worker for server-side request handling.
- Identity and Access: authenticated users, organization membership, and role checks.
- Database: Cloudflare D1 for organizations, assessments, findings, scopes, and audit events.
- Assessment Engine: deterministic, versioned security rules.
- AI Assistant: Workers AI for bounded explanations and report wording.
- Reports: evidence-backed assessment summaries.

Private file storage such as R2 may be added later, after access control, retention, and deletion requirements are implemented.

## 4. Organization and Access Model
Every customer belongs to an organization.
Roles:
- Owner: manages the organization.
- Admin: manages members and assessments.
- Analyst: creates and reviews assessments.
- Viewer: reads authorized reports.

Every organization-owned record must include an organization identifier. The server must verify membership and permissions on every protected request. Access is denied by default.

Authentication must use a properly validated identity provider. Do not build a homemade password or session system without a reviewed security design.

## 5. Core Data Model
- organizations: customer organizations.
- users: user identity records.
- memberships: user, organization, and role relationships.
- assessment_scopes: authorized assessment boundaries and expiry.
- assessments: assessment status, target type, rule version, and timestamps.
- findings: title, severity, confidence, status, and remediation.
- evidence_items: supporting evidence and source location.
- audit_events: security-relevant actions.
- report_exports: report metadata and access records.

All customer-owned records must be protected against cross-organization access.

## 6. Assessment Workflow
1. Customer creates an assessment.
2. System records the target type and authorized scope.
3. Customer supplies sanitized configuration or policy data.
4. Server validates and processes the input.
5. Deterministic rules produce candidate findings.
6. Evidence and rule results are stored.
7. A human reviews findings.
8. AI may explain existing evidence but cannot invent or upgrade findings.
9. System generates a report with limitations and remediation.

## 7. Security Requirements
- Require authentication for protected operations.
- Enforce server-side role and organization authorization.
- Validate all input using strict schemas.
- Apply request size limits and rate limits.
- Prevent cross-tenant data access.
- Keep secrets out of browser code, GitHub, and logs.
- Store credentials only in approved server-side secrets.
- Redact sensitive data from logs and reports.
- Record important actions in an append-only audit trail.
- Do not fetch arbitrary customer URLs.
- Do not accept secrets, private keys, or seed phrases as assessment input.

## 8. Evidence and Finding Rules
A finding must include:
- Affected component.
- Security rule and rule version.
- Evidence location and explanation.
- Severity and confidence.
- Reproduction or verification notes, when applicable.
- Recommended remediation.

A scanner indicator alone is not proof of a vulnerability. Unverified results must remain unconfirmed.

## 9. AI Safety Boundary
AI is an assistant, not the source of truth. It may summarize evidence, explain known findings, and draft remediation guidance. It must not create evidence, execute tools, change scope, perform tests, or independently confirm vulnerabilities.

## 10. Testing and Acceptance Criteria
Before release, automated tests must verify:
- Unauthenticated requests are rejected.
- Users cannot access another organization's records.
- Roles are enforced on the server.
- Invalid and oversized input is rejected.
- Out-of-scope assessment requests are rejected.
- Audit events are recorded.
- Identical inputs and rule versions produce repeatable results.
- AI cannot create a confirmed finding without deterministic evidence.
- Secrets are absent from client assets and logs.

## 11. Delivery Phases
Phase 1: architecture and threat model.
Phase 2: secure identity, organization, and authorization foundation.
Phase 3: deterministic assessment engine.
Phase 4: evidence-backed findings and reports.
Phase 5: dashboard and customer workflows.
Phase 6: carefully reviewed integrations and authorized testing capabilities.

## 12. Implementation Status
This document describes the intended architecture. It does not claim that these controls or features have already been implemented. Each feature must be implemented, tested, and reviewed before being marked complete.
