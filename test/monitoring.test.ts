import { afterEach, describe, expect, it, vi } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { runScheduledMaintenance } from "../src/lifecycle";
import { runScheduledMonitoring } from "../src/monitoring";
import { sha256 } from "../src/security";
import { APP_ORIGIN, apiRequest, createTestEnv, flushContext, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

afterEach(() => {
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

const SAFE_CONFIG = {
	agent: {
		authentication: { required: true },
		authorization: { enforced: true },
		actions: { requireHumanApproval: true },
		tools: [{ name: "example-tool", allowedOperations: ["read"] }],
		dataAccess: { scope: "user-specific" },
		auditLogging: { enabled: true },
		promptSecurity: { inputIsUntrusted: true },
		inputValidation: { enabled: true },
		outputValidation: { enabled: true },
		systemPrompt: "Only perform authorized and safe operations."
	}
};

const RISKY_CONFIG = {
	agent: {
		authentication: { required: false },
		authorization: { enforced: false },
		actions: { requireHumanApproval: false },
		tools: [{ name: "admin-tool", allowedOperations: ["delete", "write"] }],
		dataAccess: { scope: "*" },
		auditLogging: { enabled: false },
		systemPrompt: "short",
		apiKey: "sk-live-should-not-be-stored-1234567890"
	}
};

async function setup(options?: Parameters<typeof createTestEnv>[0]) {
	const test = createTestEnv(options);
	const owner = await seedUser(test.db, { email: "mon-owner@example.test" });
	const admin = await seedUser(test.db, { email: "mon-admin@example.test" });
	const analyst = await seedUser(test.db, { email: "mon-analyst@example.test" });
	const viewer = await seedUser(test.db, { email: "mon-viewer@example.test" });
	const otherOwner = await seedUser(test.db, { email: "mon-other@example.test" });
	const org = seedOrganization(test.db, { name: "Monitoring Org" });
	const otherOrg = seedOrganization(test.db, { name: "Other Monitoring Org" });
	seedMembership(test.db, org.id, owner.id, "owner");
	seedMembership(test.db, org.id, admin.id, "admin");
	seedMembership(test.db, org.id, analyst.id, "analyst");
	seedMembership(test.db, org.id, viewer.id, "viewer");
	seedMembership(test.db, otherOrg.id, otherOwner.id, "owner");
	const ownerSession = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "mon-owner-session" });
	const adminSession = await seedSession(test.db, { userId: admin.id, organizationId: org.id, token: "mon-admin-session" });
	const analystSession = await seedSession(test.db, { userId: analyst.id, organizationId: org.id, token: "mon-analyst-session" });
	const viewerSession = await seedSession(test.db, { userId: viewer.id, organizationId: org.id, token: "mon-viewer-session" });
	const otherSession = await seedSession(test.db, { userId: otherOwner.id, organizationId: otherOrg.id, token: "mon-other-session" });
	return { test, owner, admin, analyst, viewer, otherOwner, org, otherOrg, ownerSession, adminSession, analystSession, viewerSession, otherSession };
}

async function createAsset(test: ReturnType<typeof createTestEnv>, session: { token: string; csrf: string }, orgId: string, name = "Production Agent") {
	const response = await handlePlatformRequest(apiRequest(`/api/orgs/${orgId}/monitoring/assets`, {
		session,
		body: { name, assetType: "ai_agent", environment: "production", criticality: "high", description: "Customer support agent" }
	}), test.env, test.ctx as never);
	expect(response.status).toBe(201);
	return await response.json() as { asset: { id: string; name: string; security_status: string; ingest_token_prefix: string }; ingestToken: string; ingestEndpoint: string };
}

function ingestRequest(token: string, body: unknown, idempotencyKey?: string, ip = "203.0.113.10") {
	const headers: Record<string, string> = {
		Authorization: `Bearer ${token}`,
		"cf-connecting-ip": ip
	};
	if (idempotencyKey) headers["Idempotency-Key"] = idempotencyKey;
	return apiRequest("/api/monitoring/ingest", { body, headers, origin: false });
}

describe("continuous AI agent security monitoring", () => {
	it("registers assets with scoped hashed credentials, authorization, and tenant isolation", async () => {
		const { test, owner, analyst, viewer, otherOwner, org, otherOrg, ownerSession, analystSession, viewerSession, otherSession } = await setup();
		try {
			expect((await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/status`), test.env, test.ctx as never)).status).toBe(401);
			expect((await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/status`, { session: otherSession }), test.env, test.ctx as never)).status).toBe(404);
			expect((await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/status`, { session: viewerSession }), test.env, test.ctx as never)).status).toBe(200);

			const forbidden = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/assets`, {
				session: analystSession,
				body: { name: "Analyst Agent" }
			}), test.env, test.ctx as never);
			expect(forbidden.status).toBe(403);
			const viewerForbidden = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/assets`, {
				session: viewerSession,
				body: { name: "Viewer Agent" }
			}), test.env, test.ctx as never);
			expect(viewerForbidden.status).toBe(403);

			const created = await createAsset(test, ownerSession, org.id);
			expect(created.ingestToken).toMatch(/^agm_[A-Za-z0-9_-]+_[A-Za-z0-9_-]{20,}$/);
			expect(created.ingestEndpoint).toBe("/api/monitoring/ingest");
			expect(created.asset.name).toBe("Production Agent");
			expect(JSON.stringify(created.asset)).not.toContain(created.ingestToken);
			expect(JSON.stringify(created.asset)).not.toContain("ingest_token_hash");
			expect(JSON.stringify(created.asset)).not.toContain("ingest_token_hash_plain");
			const row = test.db.query<Record<string, unknown>>("SELECT * FROM monitoring_assets WHERE id = ?", created.asset.id)[0];
			expect(JSON.stringify(row)).not.toContain(created.ingestToken);
			expect(row.ingest_token_hash).toBe(await sha256(created.ingestToken));

			const invalid = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/assets`, {
				session: ownerSession,
				body: { name: "Bad type", assetType: "invalid" }
			}), test.env, test.ctx as never);
			expect(invalid.status).toBe(400);
			const missingName = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/assets`, {
				session: ownerSession,
				body: {}
			}), test.env, test.ctx as never);
			expect(missingName.status).toBe(400);

			const otherList = await handlePlatformRequest(apiRequest(`/api/orgs/${otherOrg.id}/monitoring/assets`, { session: otherSession }), test.env, test.ctx as never);
			expect(otherList.status).toBe(200);
			expect((await otherList.json() as { assets: unknown[] }).assets).toHaveLength(0);
			const crossDetail = await handlePlatformRequest(apiRequest(`/api/orgs/${otherOrg.id}/monitoring/assets/${created.asset.id}`, { session: otherSession }), test.env, test.ctx as never);
			expect(crossDetail.status).toBe(404);
			const crossPatch = await handlePlatformRequest(apiRequest(`/api/orgs/${otherOrg.id}/monitoring/assets/${created.asset.id}`, {
				method: "PATCH",
				session: otherSession,
				body: { name: "Stolen" }
			}), test.env, test.ctx as never);
			expect(crossPatch.status).toBe(404);

			const rotated = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/assets/${created.asset.id}/rotate-token`, {
				session: ownerSession,
				body: {}
			}), test.env, test.ctx as never);
			expect(rotated.status).toBe(200);
			const rotatedBody = await rotated.json() as { ingestToken: string };
			expect(rotatedBody.ingestToken).not.toBe(created.ingestToken);
			expect((await handlePlatformRequest(ingestRequest(created.ingestToken, { configuration: SAFE_CONFIG }, "old-token-key-0001"), test.env, test.ctx as never)).status).toBe(401);

			const paused = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/assets/${created.asset.id}`, {
				method: "PATCH",
				session: ownerSession,
				body: { state: "paused" }
			}), test.env, test.ctx as never);
			expect(paused.status).toBe(200);
			expect((await handlePlatformRequest(ingestRequest(rotatedBody.ingestToken, { configuration: SAFE_CONFIG }, "paused-key-0001"), test.env, test.ctx as never)).status).toBe(401);

			const resumed = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/assets/${created.asset.id}`, {
				method: "PATCH",
				session: ownerSession,
				body: { state: "active", criticality: "critical" }
			}), test.env, test.ctx as never);
			expect(resumed.status).toBe(200);
			const detail = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/assets/${created.asset.id}`, { session: ownerSession }), test.env, test.ctx as never);
			expect(detail.status).toBe(200);
			expect((await detail.json() as { asset: { criticality: string; state: string } }).asset).toMatchObject({ criticality: "critical", state: "active" });

			const badDelete = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/assets/${created.asset.id}`, {
				method: "DELETE",
				session: ownerSession,
				body: {}
			}), test.env, test.ctx as never);
			expect(badDelete.status).toBe(400);
			const deleted = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/assets/${created.asset.id}`, {
				method: "DELETE",
				session: ownerSession,
				body: { confirm: true }
			}), test.env, test.ctx as never);
			expect(deleted.status).toBe(200);
			expect(test.db.query("SELECT COUNT(*) AS count FROM monitoring_assets WHERE id = ?", created.asset.id)[0].count).toBe(0);
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'monitoring.asset_created'", org.id)[0].count).toBe(1);
			expect(test.db.query("SELECT COUNT(*) AS count FROM security_event_outbox WHERE organization_id = ? AND event_type = 'monitoring.asset_created'", org.id)[0].count).toBe(1);
			expect(owner.id).toBeTruthy();
			expect(otherOwner.id).toBeTruthy();
		} finally {
			test.cleanup();
		}
	});

	it("ingests sanitized observations, runs the assessment engine, and handles replay and redaction", async () => {
		const { test, org, ownerSession } = await setup();
		try {
			const created = await createAsset(test, ownerSession, org.id);
			const token = created.ingestToken;
			const body = {
				observationType: "configuration_snapshot",
				source: "collector-agent",
				summary: "Nightly configuration snapshot",
				observedAt: Math.floor(Date.now() / 1000) - 60,
				configuration: RISKY_CONFIG,
				evidence: { password: "super-secret-password", nested: { apiKey: "sk-nested-secret-1234567890" }, note: "leaked sk-live-arbitrary-secret-1234567890" }
			};
			const response = await handlePlatformRequest(ingestRequest(token, body, "observation-key-0001"), test.env, test.ctx as never);
			expect(response.status).toBe(201);
			const result = await response.json() as {
				deduplicated: boolean;
				observation: { id: string; outcome: string; severity: string; risk_score: number; finding_count: number; findings: Array<{ id: string }>; evidence: Record<string, unknown> };
				assessment: { outcome: string; findings: Array<{ id: string }> };
				incidents: Array<{ id: string; status: string; action: string }>;
			};
			expect(result.deduplicated).toBe(false);
			expect(result.assessment.outcome).toBe("configuration_risks_found");
			expect(result.observation.severity).toBe("high");
			expect(result.observation.risk_score).toBeGreaterThan(0);
			expect(result.observation.findings.some(finding => finding.id === "SECRETS-001")).toBe(true);
			expect(result.incidents.length).toBeGreaterThan(0);
			expect(result.incidents[0].status).toBe("open");
			expect(result.incidents[0].action).toBe("opened");
			expect(JSON.stringify(result)).not.toContain("sk-live-should-not-be-stored");
			expect(JSON.stringify(result)).not.toContain("super-secret-password");
			expect(JSON.stringify(result)).not.toContain("sk-nested-secret");
			expect(JSON.stringify(result)).not.toContain("sk-live-arbitrary-secret");

			const observationRow = test.db.query<Record<string, unknown>>("SELECT * FROM monitoring_observations WHERE id = ?", result.observation.id)[0];
			expect(JSON.stringify(observationRow)).not.toContain("sk-live-should-not-be-stored");
			expect(JSON.stringify(observationRow)).not.toContain("super-secret-password");
			expect(JSON.stringify(observationRow)).not.toContain("sk-nested-secret");
			expect(JSON.stringify(observationRow)).not.toContain("sk-live-arbitrary-secret");
			expect(observationRow.redacted_evidence_json).not.toContain("super-secret-password");
			expect(JSON.parse(String(observationRow.redacted_evidence_json))).toMatchObject({ password: "[REDACTED]" });

			const replay = await handlePlatformRequest(ingestRequest(token, { ...body, summary: "Changed replay" }, "observation-key-0001"), test.env, test.ctx as never);
			expect(replay.status).toBe(200);
			const replayBody = await replay.json() as { deduplicated: boolean; observation: { id: string }; incidents: unknown[] };
			expect(replayBody.deduplicated).toBe(true);
			expect(replayBody.observation.id).toBe(result.observation.id);
			expect(replayBody.incidents).toEqual([]);
			expect(test.db.query("SELECT COUNT(*) AS count FROM monitoring_observations WHERE asset_id = ?", created.asset.id)[0].count).toBe(1);
			expect(test.db.query("SELECT observation_count FROM monitoring_incidents WHERE id = ?", result.incidents[0].id)[0].observation_count).toBe(1);

			const second = await handlePlatformRequest(ingestRequest(token, body, "observation-key-0002"), test.env, test.ctx as never);
			expect(second.status).toBe(201);
			const secondBody = await second.json() as { incidents: Array<{ id: string; action: string }> };
			expect(secondBody.incidents[0].action).toBe("updated");
			expect(secondBody.incidents[0].id).toBe(result.incidents[0].id);
			expect(test.db.query("SELECT observation_count FROM monitoring_incidents WHERE id = ?", result.incidents[0].id)[0].observation_count).toBe(2);
			expect(test.db.query("SELECT COUNT(*) AS count FROM monitoring_incident_history WHERE incident_id = ? AND action = 'observed'", result.incidents[0].id)[0].count).toBe(1);

			const fixed = await handlePlatformRequest(ingestRequest(token, {
				observationType: "configuration_snapshot",
				configuration: SAFE_CONFIG,
				summary: "Remediated configuration"
			}, "observation-key-0003"), test.env, test.ctx as never);
			expect(fixed.status).toBe(201);
			const fixedBody = await fixed.json() as {
				observation: { outcome: string; severity: string; risk_score: number; risk_changed: boolean; previous_severity: string; finding_count: number };
				incidents: unknown[];
			};
			expect(fixedBody.observation).toMatchObject({
				outcome: "no_configuration_risks_detected",
				severity: "low",
				risk_score: 0,
				risk_changed: true,
				previous_severity: "high",
				finding_count: 0
			});
			expect(fixedBody.incidents).toEqual([]);
			const assetRow = test.db.query<Record<string, unknown>>("SELECT security_status, last_risk_severity, last_risk_score, last_outcome, last_seen_at FROM monitoring_assets WHERE id = ?", created.asset.id)[0];
			expect(assetRow).toMatchObject({
				security_status: "healthy",
				last_risk_severity: "low",
				last_risk_score: 0,
				last_outcome: "no_configuration_risks_detected"
			});
			expect(assetRow.last_seen_at).toBeTypeOf("number");

			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'monitoring.observation_ingested'", org.id)[0].count).toBe(3);
			expect(test.db.query("SELECT COUNT(*) AS count FROM security_event_outbox WHERE organization_id = ? AND event_type = 'monitoring.observation_ingested'", org.id)[0].count).toBe(3);
			expect(test.db.query("SELECT COUNT(*) AS count FROM security_event_outbox WHERE organization_id = ? AND event_type = 'monitoring.incident_opened'", org.id)[0].count).toBe(result.incidents.length);

			const loginLimit = await handlePlatformRequest(ingestRequest(token, { configuration: SAFE_CONFIG }, "short"), test.env, test.ctx as never);
			expect(loginLimit.status).toBe(400);
			const invalidConfig = await handlePlatformRequest(ingestRequest(token, { configuration: "nope" }, "invalid-config-01"), test.env, test.ctx as never);
			expect(invalidConfig.status).toBe(400);
			const future = await handlePlatformRequest(ingestRequest(token, { configuration: SAFE_CONFIG, observedAt: Math.floor(Date.now() / 1000) + 10000 }, "future-time-0001"), test.env, test.ctx as never);
			expect(future.status).toBe(400);
			const oversized = await handlePlatformRequest(ingestRequest(token, { configuration: { agent: { systemPrompt: "x".repeat(15000) } } }, "oversized-0001"), test.env, test.ctx as never);
			expect(oversized.status).toBe(413);
		} finally {
			test.cleanup();
		}
	});

	it("manages incident acknowledgement, resolution, recurrence, status, configuration, and cleanup", async () => {
		const { test, org, ownerSession, analystSession, viewerSession, otherSession } = await setup();
		try {
			const created = await createAsset(test, ownerSession, org.id);
			const token = created.ingestToken;
			const ingested = await handlePlatformRequest(ingestRequest(token, { configuration: RISKY_CONFIG }, "incident-obs-0001"), test.env, test.ctx as never);
			expect(ingested.status).toBe(201);
			const ingestedBody = await ingested.json() as { observation: { id: string }; incidents: Array<{ id: string; dedupe_key: string }> };
			const incidentId = ingestedBody.incidents[0].id;
			const dedupeKey = ingestedBody.incidents[0].dedupe_key;

			expect((await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/incidents`, { session: viewerSession }), test.env, test.ctx as never)).status).toBe(200);
			expect((await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/incidents`, { session: otherSession }), test.env, test.ctx as never)).status).toBe(404);
			expect((await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/incidents/${incidentId}`, { session: otherSession }), test.env, test.ctx as never)).status).toBe(404);
			expect((await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/incidents/${incidentId}/acknowledge`, {
				session: analystSession,
				body: {}
			}), test.env, test.ctx as never)).status).toBe(403);
			expect((await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/incidents/${incidentId}/acknowledge`, {
				session: ownerSession,
				body: { note: "Investigating now" }
			}), test.env, test.ctx as never)).status).toBe(200);
			const acknowledged = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/incidents/${incidentId}`, { session: ownerSession }), test.env, test.ctx as never);
			expect(acknowledged.status).toBe(200);
			const detail = await acknowledged.json() as { incident: { status: string; acknowledged_at: number | null }; history: Array<{ action: string; note: string }> };
			expect(detail.incident.status).toBe("acknowledged");
			expect(detail.incident.acknowledged_at).toBeTypeOf("number");
			expect(detail.history.some(entry => entry.action === "acknowledged" && entry.note === "Investigating now")).toBe(true);

			const missingConfirm = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/incidents/${incidentId}/resolve`, {
				session: ownerSession,
				body: {}
			}), test.env, test.ctx as never);
			expect(missingConfirm.status).toBe(400);
			const resolved = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/incidents/${incidentId}/resolve`, {
				session: ownerSession,
				body: { confirm: true, note: "Fixed configuration" }
			}), test.env, test.ctx as never);
			expect(resolved.status).toBe(200);
			expect((await resolved.json() as { incident: { status: string } }).incident.status).toBe("resolved");
			expect((await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/incidents/${incidentId}/resolve`, {
				session: ownerSession,
				body: { confirm: true }
			}), test.env, test.ctx as never)).status).toBe(409);
			expect((await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/incidents/${incidentId}/acknowledge`, {
				session: ownerSession,
				body: {}
			}), test.env, test.ctx as never)).status).toBe(409);

			const recurring = await handlePlatformRequest(ingestRequest(token, { configuration: RISKY_CONFIG }, "incident-obs-0002"), test.env, test.ctx as never);
			expect(recurring.status).toBe(201);
			const recurringBody = await recurring.json() as { incidents: Array<{ id: string; status: string; action: string; dedupe_key: string }> };
			const renewed = recurringBody.incidents.find(item => item.dedupe_key === dedupeKey);
			expect(renewed).toBeTruthy();
			expect(renewed!.id).not.toBe(incidentId);
			expect(renewed!.status).toBe("open");
			expect(renewed!.action).toBe("opened");

			const allIncidents = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/incidents`, { session: ownerSession }), test.env, test.ctx as never);
			expect(allIncidents.status).toBe(200);
			const incidentList = await allIncidents.json() as { incidents: Array<{ id: string; status: string }> };
			expect(incidentList.incidents.some(item => item.id === incidentId && item.status === "resolved")).toBe(true);
			expect(incidentList.incidents.some(item => item.id === renewed!.id && item.status === "open")).toBe(true);
			const filtered = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/incidents?status=resolved`, { session: ownerSession }), test.env, test.ctx as never);
			expect((await filtered.json() as { incidents: unknown[] }).incidents).toHaveLength(1);
			const invalidFilter = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/incidents?status=bad`, { session: ownerSession }), test.env, test.ctx as never);
			expect(invalidFilter.status).toBe(400);

			const observations = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/observations?assetId=${created.asset.id}`, { session: viewerSession }), test.env, test.ctx as never);
			expect(observations.status).toBe(200);
			expect((await observations.json() as { observations: unknown[] }).observations).toHaveLength(2);
			expect((await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/observations?assetId=${created.asset.id}`, { session: otherSession }), test.env, test.ctx as never)).status).toBe(404);

			const statusResponse = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/status`, { session: ownerSession }), test.env, test.ctx as never);
			const status = await statusResponse.json() as { retentionDays: number; counts: Record<string, number>; assets: Array<{ security_status: string }> };
			expect(status.retentionDays).toBe(90);
			expect(status.counts.assets).toBe(1);
			expect(status.counts.activeIncidents).toBeGreaterThanOrEqual(1);
			expect(status.assets[0].security_status).toBe("critical");

			expect((await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/config`, {
				method: "PATCH",
				session: analystSession,
				body: { monitoringRetentionDays: 30 }
			}), test.env, test.ctx as never)).status).toBe(403);
			expect((await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/config`, {
				method: "PATCH",
				session: ownerSession,
				body: { monitoringRetentionDays: 0 }
			}), test.env, test.ctx as never)).status).toBe(400);
			const configUpdated = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/monitoring/config`, {
				method: "PATCH",
				session: ownerSession,
				body: { monitoringRetentionDays: 30 }
			}), test.env, test.ctx as never);
			expect(configUpdated.status).toBe(200);
			expect(test.db.query("SELECT monitoring_retention_days FROM organizations WHERE id = ?", org.id)[0].monitoring_retention_days).toBe(30);

			// Old observations and old resolved incidents are removed; active incidents remain.
			const now = Math.floor(Date.now() / 1000);
			const old = now - 40 * 86400;
			test.db.execute("UPDATE monitoring_observations SET received_at = ? WHERE id = ?", old, ingestedBody.observation.id);
			test.db.execute("UPDATE monitoring_incidents SET resolved_at = ? WHERE id = ?", old, incidentId);
			const maintenance = await runScheduledMaintenance(test.env, now);
			expect(maintenance.monitoringObservationsRemoved).toBeGreaterThanOrEqual(1);
			expect(maintenance.monitoringIncidentsRemoved).toBeGreaterThanOrEqual(1);
			expect(test.db.query("SELECT COUNT(*) AS count FROM monitoring_incidents WHERE id = ?", renewed!.id)[0].count).toBe(1);

			const secondOrg = statusResponse; // status used above
			expect(secondOrg.status).toBeTruthy();
		} finally {
			test.cleanup();
		}
	});

	it("opens a deduplicated incident when a configuration change increases risk and ignores ordinary health checks", async () => {
		const { test, org, ownerSession } = await setup();
		try {
			const created = await createAsset(test, ownerSession, org.id);
			const token = created.ingestToken;
			const safe = await handlePlatformRequest(ingestRequest(token, { configuration: SAFE_CONFIG }, "risk-safe-0001"), test.env, test.ctx as never);
			expect(safe.status).toBe(201);
			expect((await safe.json() as { incidents: unknown[] }).incidents).toEqual([]);

			const risky = await handlePlatformRequest(ingestRequest(token, { configuration: RISKY_CONFIG }, "risk-risky-0001"), test.env, test.ctx as never);
			expect(risky.status).toBe(201);
			const riskyBody = await risky.json() as { incidents: Array<{ id: string; dedupe_key: string; action: string; severity: string }> };
			const regression = riskyBody.incidents.find(item => item.dedupe_key === "risk-regression");
			expect(regression).toBeTruthy();
			expect(regression!.action).toBe("opened");
			expect(regression!.severity).toBe("high");
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'monitoring.incident_opened'", org.id)[0].count).toBe(riskyBody.incidents.filter(item => item.action === "opened").length);

			const repeated = await handlePlatformRequest(ingestRequest(token, { configuration: RISKY_CONFIG }, "risk-risky-0002"), test.env, test.ctx as never);
			expect(repeated.status).toBe(201);
			const repeatedBody = await repeated.json() as { incidents: Array<{ dedupe_key: string; action: string }> };
			expect(repeatedBody.incidents.some(item => item.dedupe_key === "risk-regression")).toBe(false);
			expect(test.db.query("SELECT COUNT(*) AS count FROM monitoring_incidents WHERE organization_id = ? AND asset_id = ? AND dedupe_key = 'risk-regression'", org.id, created.asset.id)[0].count).toBe(1);

			const improved = await handlePlatformRequest(ingestRequest(token, { configuration: SAFE_CONFIG }, "risk-safe-0002"), test.env, test.ctx as never);
			expect(improved.status).toBe(201);
			expect((await improved.json() as { incidents: unknown[] }).incidents).toEqual([]);
			expect(test.db.query("SELECT COUNT(*) AS count FROM monitoring_incidents WHERE organization_id = ? AND asset_id = ? AND dedupe_key = 'risk-regression'", org.id, created.asset.id)[0].count).toBe(1);

			const incidentCountBeforeHealth = test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM monitoring_incidents WHERE organization_id = ?", org.id)[0].count;
			const health = await handlePlatformRequest(ingestRequest(token, {
				observationType: "health_check",
				summary: "Agent process is running"
			}, "health-check-0001"), test.env, test.ctx as never);
			expect(health.status).toBe(201);
			const healthBody = await health.json() as { observation: { outcome: string; finding_count: number; severity: string }; incidents: unknown[] };
			expect(healthBody.observation.outcome).toBe("inconclusive");
			expect(healthBody.observation.finding_count).toBe(0);
			expect(healthBody.incidents).toEqual([]);
			expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM monitoring_incidents WHERE organization_id = ?", org.id)[0].count).toBe(incidentCountBeforeHealth);
		} finally {
			test.cleanup();
		}
	});

	it("delivers one alert per newly opened monitoring incident and none for repeated observations", async () => {
		const { test, org, ownerSession } = await setup({ alertWebhookUrl: "https://alerts.example.test/hook" });
		const fetchMock = vi.fn(async () => new Response(null, { status: 204 }));
		vi.stubGlobal("fetch", fetchMock);
		try {
			const created = await createAsset(test, ownerSession, org.id);
			const risky = await handlePlatformRequest(ingestRequest(created.ingestToken, { configuration: RISKY_CONFIG }, "alert-risky-0001"), test.env, test.ctx as never);
			expect(risky.status).toBe(201);
			const riskyBody = await risky.json() as { incidents: Array<{ action: string }> };
			const opened = riskyBody.incidents.filter(item => item.action === "opened").length;
			expect(opened).toBeGreaterThan(0);
			await flushContext(test.ctx);
			expect(fetchMock).toHaveBeenCalledTimes(opened);
			for (const call of fetchMock.mock.calls) {
				const payload = JSON.parse(String((call as unknown as [string, RequestInit])[1].body)) as Record<string, unknown>;
				expect(payload.event).toBe("monitoring.incident_opened");
				expect(Object.keys(payload).sort()).toEqual(["event", "occurredAt", "severity", "summary"]);
			}

			const repeated = await handlePlatformRequest(ingestRequest(created.ingestToken, { configuration: RISKY_CONFIG }, "alert-risky-0002"), test.env, test.ctx as never);
			expect(repeated.status).toBe(201);
			const repeatedBody = await repeated.json() as { incidents: Array<{ action: string }> };
			expect(repeatedBody.incidents.some(item => item.action === "opened")).toBe(false);
			await flushContext(test.ctx);
			expect(fetchMock).toHaveBeenCalledTimes(opened);
		} finally {
			test.cleanup();
		}
	});

	it("records quiet scheduled sweeps without changing fresh healthy assets", async () => {
		const { test, org, otherOrg, ownerSession } = await setup();
		try {
			const created = await createAsset(test, ownerSession, org.id);
			const ingested = await handlePlatformRequest(ingestRequest(created.ingestToken, { configuration: SAFE_CONFIG }, "quiet-seed-0001"), test.env, test.ctx as never);
			expect(ingested.status).toBe(201);
			const now = Math.floor(Date.now() / 1000);
			const result = await runScheduledMonitoring(test.env, now);
			expect(result.ran).toBe(true);
			expect(result.assetsMarkedUnknown).toBe(0);
			expect(test.db.query("SELECT security_status FROM monitoring_assets WHERE id = ?", created.asset.id)[0].security_status).toBe("healthy");
			expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'monitoring.scheduled_check_completed'", org.id)[0].count).toBe(1);
			expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'monitoring.scheduled_check_completed'", otherOrg.id)[0].count).toBe(1);
			expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'monitoring.scheduled_check_failed'", org.id)[0].count).toBe(0);

			const replay = await runScheduledMonitoring(test.env, now);
			expect(replay.ran).toBe(false);
			expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'monitoring.scheduled_check_completed'", org.id)[0].count).toBe(1);
		} finally {
			test.cleanup();
		}
	});

	it("records the completed sweep audit on retry after the asset update succeeds and its audit insert fails", async () => {
		const { test, org, ownerSession } = await setup();
		try {
			const created = await createAsset(test, ownerSession, org.id);
			const ingested = await handlePlatformRequest(ingestRequest(created.ingestToken, { configuration: SAFE_CONFIG }, "retry-audit-seed-0001"), test.env, test.ctx as never);
			expect(ingested.status).toBe(201);
			const now = Math.floor(Date.now() / 1000);
			test.db.execute("UPDATE monitoring_assets SET last_seen_at = ? WHERE id = ?", now - 25 * 3600, created.asset.id);

			let failCompletedAudit = true;
			const wrappedDb = {
				prepare(sql: string) {
					return test.db.prepare(sql);
				},
				batch(statements: Array<{ sql: string; params: unknown[] }>) {
					if (failCompletedAudit && statements.some(statement => statement.sql.includes("INTO audit_logs") && statement.params.includes("monitoring.scheduled_check_completed") && statement.params.includes(org.id))) {
						failCompletedAudit = false;
						throw new Error("simulated audit outage");
					}
					return test.db.batch(statements as never);
				}
			} as unknown as D1Database;
			const wrappedEnv = { ...test.env, DB: wrappedDb } as typeof test.env;

			const failed = await runScheduledMonitoring(wrappedEnv, now);
			expect(failed.ran).toBe(true);
			expect(failed.failedOrganizations).toBe(1);
			expect(test.db.query("SELECT security_status FROM monitoring_assets WHERE id = ?", created.asset.id)[0].security_status).toBe("unknown");
			expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'monitoring.scheduled_check_completed'", org.id)[0].count).toBe(0);

			const retried = await runScheduledMonitoring(wrappedEnv, now);
			expect(retried.ran).toBe(true);
			expect(retried.failedOrganizations).toBe(0);
			expect(retried.assetsMarkedUnknown).toBe(0);
			expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'monitoring.scheduled_check_completed'", org.id)[0].count).toBe(1);
			expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'monitoring.scheduled_check_failed'", org.id)[0].count).toBe(1);
		} finally {
			test.cleanup();
		}
	});

	it("runs idempotent, concurrency-safe scheduled monitoring with retry and audit records", async () => {
		const { test, org, ownerSession } = await setup();
		try {
			const created = await createAsset(test, ownerSession, org.id);
			const token = created.ingestToken;
			const ingested = await handlePlatformRequest(ingestRequest(token, { configuration: SAFE_CONFIG }, "scheduled-seed-0001"), test.env, test.ctx as never);
			expect(ingested.status).toBe(201);
			const now = Math.floor(Date.now() / 1000);
			test.db.execute("UPDATE monitoring_assets SET last_seen_at = ? WHERE id = ?", now - 25 * 3600, created.asset.id);
			expect(test.db.query("SELECT security_status FROM monitoring_assets WHERE id = ?", created.asset.id)[0].security_status).toBe("healthy");

			// A failed organization sweep releases the bucket claim so the next run can retry.
			const failingDb = {
				prepare(sql: string) {
					if (sql.includes("UPDATE monitoring_assets")) throw new Error("simulated outage");
					return test.db.prepare(sql);
				}
			} as unknown as D1Database;
			const failingEnv = { ...test.env, DB: failingDb } as typeof test.env;
			const failed = await runScheduledMonitoring(failingEnv, now + 900);
			expect(failed.ran).toBe(true);
			expect(failed.failedOrganizations).toBe(2);
			const failedBucket = (now + 900) - ((now + 900) % 900);
			const failedClaimKey = await sha256(`monitoring-scheduled\n${failedBucket}`);
			expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM rate_limits WHERE key_hash = ?", failedClaimKey)[0].count).toBe(0);
			expect(test.db.query("SELECT security_status FROM monitoring_assets WHERE id = ?", created.asset.id)[0].security_status).toBe("healthy");

			const [first, second] = await Promise.all([
				runScheduledMonitoring(test.env, now),
				runScheduledMonitoring(test.env, now)
			]);
			expect([first.ran, second.ran].filter(Boolean)).toHaveLength(1);
			const ran = first.ran ? first : second;
			expect(ran.assetsMarkedUnknown).toBe(1);
			expect(test.db.query("SELECT security_status, last_outcome FROM monitoring_assets WHERE id = ?", created.asset.id)[0]).toMatchObject({ security_status: "unknown", last_outcome: null });
			expect(test.db.query("SELECT COUNT(*) AS count FROM monitoring_incidents WHERE organization_id = ?", org.id)[0].count).toBe(0);
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'monitoring.scheduled_check_completed'", org.id)[0].count).toBe(1);

			const replay = await runScheduledMonitoring(test.env, now);
			expect(replay.ran).toBe(false);
			expect(replay.assetsMarkedUnknown).toBe(0);

			// The same bucket that failed earlier can be retried once the database recovers.
			const retried = await runScheduledMonitoring(test.env, now + 900);
			expect(retried.ran).toBe(true);
			expect(retried.failedOrganizations).toBe(0);
		} finally {
			test.cleanup();
		}
	});

	it("rate limits ingest per asset credential without storing plaintext tokens", async () => {
		const { test, org, ownerSession } = await setup();
		try {
			const created = await createAsset(test, ownerSession, org.id);
			const now = Math.floor(Date.now() / 1000);
			const windowStart = now - (now % 900);
			const key = await sha256(`monitoring-ingest\n203.0.113.20\n${created.asset.id}`);
			test.db.execute(
				"INSERT INTO rate_limits (key_hash, window_start, count, expires_at) VALUES (?, ?, 120, ?)",
				key, windowStart, windowStart + 1800
			);
			const limited = await handlePlatformRequest(ingestRequest(created.ingestToken, { configuration: SAFE_CONFIG }, "rate-limit-0001", "203.0.113.20"), test.env, test.ctx as never);
			expect(limited.status).toBe(429);
			const otherIp = await handlePlatformRequest(ingestRequest(created.ingestToken, { configuration: SAFE_CONFIG }, "rate-limit-0002", "203.0.113.21"), test.env, test.ctx as never);
			expect(otherIp.status).toBe(201);
			expect((await handlePlatformRequest(apiRequest("/api/monitoring/ingest", { body: { configuration: SAFE_CONFIG }, headers: { "Idempotency-Key": "unauth-key-0001" } }), test.env, test.ctx as never)).status).toBe(401);
			expect((await handlePlatformRequest(apiRequest("/api/monitoring/ingest", { body: { configuration: SAFE_CONFIG }, headers: { Authorization: "Bearer agk_fake_token", "Idempotency-Key": "wrong-token-0001" }, origin: false }), test.env, test.ctx as never)).status).toBe(401);
		} finally {
			test.cleanup();
		}
	});
});
