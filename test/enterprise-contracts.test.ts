import { describe, expect, it } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { recordUsage } from "../src/contracts";
import { apiRequest, createTestEnv, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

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

async function setup() {
  const test = createTestEnv();
  test.env.PLATFORM_ADMIN_TOKEN = `agp_${"a".repeat(64)}`;
  const owner = await seedUser(test.db, { email: "contract-owner@example.test" });
  const admin = await seedUser(test.db, { email: "contract-admin@example.test" });
  const analyst = await seedUser(test.db, { email: "contract-analyst@example.test" });
  const otherOwner = await seedUser(test.db, { email: "contract-other@example.test" });
  const org = seedOrganization(test.db, { name: "Contract Org" });
  const otherOrg = seedOrganization(test.db, { name: "Other Contract Org" });
  seedMembership(test.db, org.id, owner.id, "owner");
  seedMembership(test.db, org.id, admin.id, "admin");
  seedMembership(test.db, org.id, analyst.id, "analyst");
  seedMembership(test.db, otherOrg.id, otherOwner.id, "owner");
  const ownerSession = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "contract-owner-session" });
  const adminSession = await seedSession(test.db, { userId: admin.id, organizationId: org.id, token: "contract-admin-session" });
  const analystSession = await seedSession(test.db, { userId: analyst.id, organizationId: org.id, token: "contract-analyst-session" });
  const otherSession = await seedSession(test.db, { userId: otherOwner.id, organizationId: otherOrg.id, token: "contract-other-session" });
  const now = Math.floor(Date.now() / 1000);
  for (const id of [ownerSession.sessionId, adminSession.sessionId, analystSession.sessionId, otherSession.sessionId]) {
    test.db.execute("UPDATE sessions SET step_up_at = ? WHERE id = ?", now, id);
  }
  return { test, org, otherOrg, ownerSession, adminSession, analystSession, otherSession };
}

async function platformContractCall(test: ReturnType<typeof createTestEnv>, orgId: string, method: "PUT" | "DELETE", body: unknown, token = test.env.PLATFORM_ADMIN_TOKEN) {
  return handlePlatformRequest(apiRequest(`/api/platform/orgs/${encodeURIComponent(orgId)}/contract`, {
    method,
    body,
    origin: false,
    headers: token ? { Authorization: `Bearer ${token}` } : {}
  }), test.env, test.ctx as never);
}

const validContract = {
  contractReference: "ENT-2026-001",
  planCode: "enterprise_standard",
  status: "active",
  seatLimit: 5,
  assetLimit: 1,
  assessmentMonthlyLimit: 1,
  observationMonthlyLimit: 1,
  billingContactEmail: "billing@example.test",
  billingNotes: "Invoice sent externally by the enterprise account team."
};

describe("enterprise contracts, entitlements, and usage metering", () => {
  it("validates enterprise-only plans and owner-only administration without pretending payment processing exists", async () => {
    const { test, org, otherOrg, ownerSession, adminSession, analystSession, otherSession } = await setup();
    try {
      const call = (session: { token: string; csrf: string }, orgId: string, method: string, body?: unknown) =>
        handlePlatformRequest(apiRequest(`/api/orgs/${orgId}/contract`, { session, method, body }), test.env, test.ctx as never);

      const initial = await call(adminSession, org.id, "GET");
      expect(initial.status).toBe(200);
      const initialBody = await initial.json() as { configured: boolean; contract: unknown; usage: { status: string; metrics: Record<string, { used: number; limit: number | null }> }; payment: { processorConnected: boolean; mode: string }; planCatalog: Array<{ code: string }> };
      expect(initialBody.configured).toBe(false);
      expect(initialBody.contract).toBeNull();
      expect(initialBody.usage.status).toBe("unmanaged");
      expect(initialBody.usage.metrics.seats).toMatchObject({ used: 3, limit: null, remaining: null, overLimit: false });
      expect(initialBody.payment.processorConnected).toBe(false);
      expect(initialBody.payment.mode).toBe("external_invoice");
      expect(initialBody.planCatalog.map(plan => plan.code)).toEqual(["enterprise_pilot", "enterprise_standard", "enterprise_plus"]);
      expect(JSON.stringify(initialBody)).not.toMatch(/consumer|starter|monthly_subscription/i);

      // Authorization and role boundaries.
      expect((await call(analystSession, org.id, "GET")).status).toBe(403);
      expect((await call(ownerSession, org.id, "PUT", validContract)).status).toBe(403);
      expect((await call(ownerSession, org.id, "DELETE", { confirm: true })).status).toBe(403);
      expect((await call(analystSession, org.id, "PUT", validContract)).status).toBe(403);
      expect((await call(adminSession, org.id, "PUT", validContract)).status).toBe(403);
      expect((await call(adminSession, org.id, "DELETE", { confirm: true })).status).toBe(403);
      expect((await call(otherSession, org.id, "GET")).status).toBe(404);
      expect((await call(otherSession, org.id, "PUT", validContract)).status).toBe(404);
      expect((await call(otherSession, otherOrg.id, "DELETE", { confirm: true })).status).toBe(403);

      expect((await platformContractCall(test, org.id, "PUT", validContract, "")).status).toBe(403);
      expect((await platformContractCall(test, org.id, "PUT", validContract, `agp_${"b".repeat(64)}`)).status).toBe(403);
      const adminTokenOnUnrelatedRoute = await handlePlatformRequest(apiRequest("/api/logout", {
        method: "POST",
        origin: false,
        headers: { Authorization: `Bearer ${test.env.PLATFORM_ADMIN_TOKEN}` }
      }), test.env, test.ctx as never);
      expect(adminTokenOnUnrelatedRoute.status).toBe(403);
      expect(await adminTokenOnUnrelatedRoute.json()).toMatchObject({ error: "Invalid request origin" });

      // Validation.
      for (const planCode of ["free", "pro", "business", "consumer_plus", ""]) {
        expect((await platformContractCall(test, org.id, "PUT", { ...validContract, planCode })).status).toBe(400);
      }
      expect((await platformContractCall(test, org.id, "PUT", { ...validContract, seatLimit: 0 })).status).toBe(400);
      expect((await platformContractCall(test, org.id, "PUT", { ...validContract, assetLimit: 1_000_001 })).status).toBe(400);
      expect((await platformContractCall(test, org.id, "PUT", { ...validContract, assessmentMonthlyLimit: 1.5 })).status).toBe(400);
      expect((await platformContractCall(test, org.id, "PUT", { ...validContract, observationMonthlyLimit: 1_000_000_001 })).status).toBe(400);
      expect((await platformContractCall(test, org.id, "PUT", { ...validContract, billingContactEmail: "not-an-email" })).status).toBe(400);
      expect((await platformContractCall(test, org.id, "PUT", { ...validContract, status: "cancelled" })).status).toBe(400);
      expect((await platformContractCall(test, org.id, "PUT", { ...validContract, contractReference: "" })).status).toBe(400);
      expect((await platformContractCall(test, org.id, "PUT", { ...validContract, effectiveFrom: 100, effectiveUntil: 90 })).status).toBe(400);
      expect((await call(ownerSession, org.id, "DELETE", {})).status).toBe(403);

      const saved = await platformContractCall(test, org.id, "PUT", validContract);
      expect(saved.status).toBe(200);
      const savedBody = await saved.json() as { configured: boolean; contract: Record<string, unknown>; usage: { status: string; metrics: Record<string, { used: number; limit: number; remaining: number; overLimit: boolean }> }; payment: { processorConnected: boolean } };
      expect(savedBody.configured).toBe(true);
      expect(savedBody.contract).toMatchObject({
        contractReference: "ENT-2026-001",
        planCode: "enterprise_standard",
        planName: "Enterprise Standard",
        status: "active",
        limits: { seats: 5, assets: 1, assessmentsMonthly: 1, monitoringObservationsMonthly: 1 },
        billingContactEmail: "billing@example.test"
      });
      expect(savedBody.usage.status).toBe("active");
      expect(savedBody.usage.metrics.assets).toMatchObject({ used: 0, limit: 1, remaining: 1, overLimit: false });
      expect(savedBody.payment.processorConnected).toBe(false);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'contract.created'", org.id)[0].count).toBe(1);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'contract.updated'", org.id)[0].count).toBe(0);

      // Updates audit as updated and preserve created_at.
      const createdRow = test.db.query<{ created_at: number }>("SELECT created_at FROM organization_contracts WHERE organization_id = ?", org.id)[0];
      const updated = await platformContractCall(test, org.id, "PUT", { ...validContract, seatLimit: 10, billingNotes: "Updated notes" });
      expect(updated.status).toBe(200);
      expect(test.db.query<{ seat_limit: number; created_at: number }>("SELECT seat_limit, created_at FROM organization_contracts WHERE organization_id = ?", org.id)[0]).toEqual({ seat_limit: 10, created_at: createdRow.created_at });
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'contract.updated'", org.id)[0].count).toBe(1);

      const usage = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/usage`, { session: adminSession }), test.env, test.ctx as never);
      expect(usage.status).toBe(200);
      expect(await usage.json()).toMatchObject({ status: "active", metrics: { seats: { used: 3, limit: 10 }, assets: { limit: 1 } } });

      const exported = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/data-export`, { session: ownerSession }), test.env, test.ctx as never);
      expect(exported.status).toBe(200);
      const exportBody = await exported.json() as Record<string, unknown>;
      expect(exportBody.contract).toMatchObject({ contract_reference: "ENT-2026-001", plan_code: "enterprise_standard" });
      expect(Array.isArray(exportBody.usageEvents)).toBe(true);
      expect(Array.isArray(exportBody.scimGroups)).toBe(true);
      expect(Array.isArray(exportBody.scimGroupMembers)).toBe(true);
      expect(exportBody).toHaveProperty("saml");
    } finally {
      test.cleanup();
    }
  });

  it("enforces seats, assets, assessments, and observations with atomic database triggers and retains metered usage", async () => {
    const { test, org, ownerSession, adminSession } = await setup();
    const call = (session: { token: string; csrf: string }, path: string, body?: unknown, method?: string) =>
      handlePlatformRequest(apiRequest(path, { session, method, body }), test.env, test.ctx as never);
    try {
      const config = await platformContractCall(test, org.id, "PUT", { ...validContract, seatLimit: 3, assetLimit: 1, assessmentMonthlyLimit: 1, observationMonthlyLimit: 1 });
      expect(config.status).toBe(200);

      // Seat limit: three members already exist, so SCIM provisioning and reactivation fail.
      const scimToken = (await (await call(ownerSession, `/api/orgs/${org.id}/scim-tokens`, { name: "Seat SCIM", role: "viewer" }, "POST")).json() as { value: string }).value;
      const scim = (path: string, body?: unknown, method?: string) =>
        handlePlatformRequest(apiRequest(path, { method, body, headers: { Authorization: `Bearer ${scimToken}` }, origin: false }), test.env, test.ctx as never);
      const base = `/scim/v2/${org.id}`;
      const blockedUser = await scim(`${base}/Users`, { userName: "seat.blocked@example.test" }, "POST");
      expect(blockedUser.status).toBe(403);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM users WHERE email = ?", "seat.blocked@example.test")[0].count).toBe(0);
      expect((await platformContractCall(test, org.id, "PUT", { ...validContract, seatLimit: 4, assetLimit: 1, assessmentMonthlyLimit: 1, observationMonthlyLimit: 1 })).status).toBe(200);
      const allowedUser = await scim(`${base}/Users`, { userName: "seat.allowed@example.test" }, "POST");
      expect(allowedUser.status).toBe(201);
      const allowedId = (await allowedUser.json() as { id: string }).id;
      // Deactivate frees a seat; reactivating over the limit fails.
      expect((await scim(`${base}/Users/${allowedId}`, { Operations: [{ op: "replace", path: "active", value: false }] }, "PATCH")).status).toBe(200);
      expect((await platformContractCall(test, org.id, "PUT", { ...validContract, seatLimit: 3, assetLimit: 1, assessmentMonthlyLimit: 1, observationMonthlyLimit: 1 })).status).toBe(200);
      expect((await scim(`${base}/Users/${allowedId}`, { Operations: [{ op: "replace", path: "active", value: true }] }, "PATCH")).status).toBe(403);

      // Asset limit: one asset allowed.
      const assetBody = { name: "Contract Agent", assetType: "ai_agent", environment: "production", criticality: "high" };
      const firstAsset = await call(ownerSession, `/api/orgs/${org.id}/monitoring/assets`, assetBody, "POST");
      expect(firstAsset.status).toBe(201);
      const asset = await firstAsset.json() as { asset: { id: string }; ingestToken: string; ingestEndpoint: string };
      const secondAsset = await call(ownerSession, `/api/orgs/${org.id}/monitoring/assets`, { ...assetBody, name: "Second Agent" }, "POST");
      expect(secondAsset.status).toBe(402);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM monitoring_assets WHERE organization_id = ?", org.id)[0].count).toBe(1);

      // AI inventory assets share the same organization-wide asset allowance.
      const blockedAiAsset = await call(ownerSession, `/api/orgs/${org.id}/ai/assets`, {
        name: "AI inventory over limit",
        assetKind: "ai_agent",
        fingerprint: "contract-ai-blocked-01"
      }, "POST");
      expect(blockedAiAsset.status).toBe(402);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM ai_assets WHERE organization_id = ?", org.id)[0].count).toBe(0);

      // Raise the shared limit to two: one monitoring asset plus one AI inventory asset.
      expect((await platformContractCall(test, org.id, "PUT", { ...validContract, assetLimit: 2 })).status).toBe(200);
      const aiAsset = await call(ownerSession, `/api/orgs/${org.id}/ai/assets`, {
        name: "Standalone AI Inventory Agent",
        assetKind: "ai_agent",
        fingerprint: "contract-ai-allowed-01",
        discoverySource: "manual"
      }, "POST");
      expect(aiAsset.status).toBe(201);

      // A third asset is blocked even when it uses the other asset API.
      const thirdMonitoringAsset = await call(ownerSession, `/api/orgs/${org.id}/monitoring/assets`, { ...assetBody, name: "Third Agent" }, "POST");
      expect(thirdMonitoringAsset.status).toBe(402);

      // Database triggers protect the shared limit even if application checks are bypassed.
      const ownerId = test.db.query<{ id: string }>("SELECT id FROM users WHERE email = ?", "contract-owner@example.test")[0].id;
      expect(() => test.db.execute(
        "INSERT INTO ai_assets (id, organization_id, fingerprint, name, asset_kind, first_seen_at, last_seen_at, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        "contract-ai-over-limit-direct", org.id, "contract-ai-direct-01", "Direct AI Asset", "ai_agent",
        Math.floor(Date.now() / 1000), Math.floor(Date.now() / 1000), ownerId, Math.floor(Date.now() / 1000), Math.floor(Date.now() / 1000)
      )).toThrow(/entitlement_limit_exceeded/);

      // AI runtime telemetry creates a linked inventory mirror for the monitoring asset.
      // Allow one AI inspection and one monitoring observation in this contract test.
      expect((await platformContractCall(test, org.id, "PUT", { ...validContract, seatLimit: 3, assetLimit: 2, observationMonthlyLimit: 2 })).status).toBe(200);
      const aiInspection = await handlePlatformRequest(apiRequest("/api/ai/ingest", {
        body: { direction: "prompt", content: "Summarize the approved weekly status report.", source: "gateway" },
        headers: { Authorization: `Bearer ${asset.ingestToken}`, "Idempotency-Key": "contract-ai-inspection-0001" },
        origin: false
      }), test.env, test.ctx as never);
      expect(aiInspection.status).toBe(201);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM ai_assets WHERE organization_id = ? AND monitoring_asset_id = ?", org.id, asset.asset.id)[0].count).toBe(1);

      // Assessment monthly limit with concurrent requests: exactly one succeeds.
      const configBody = { config: SAFE_CONFIG };
      const [assessA, assessB] = await Promise.all([
        call(adminSession, `/api/orgs/${org.id}/assessments`, configBody, "POST"),
        call(adminSession, `/api/orgs/${org.id}/assessments`, configBody, "POST")
      ]);
      expect([assessA.status, assessB.status].sort()).toEqual([201, 402]);
      expect(test.db.query<{ count: number; total: number }>("SELECT COUNT(*) AS count, COALESCE(SUM(quantity), 0) AS total FROM organization_usage_events WHERE organization_id = ? AND metric = 'assessments'", org.id)[0]).toEqual({ count: 1, total: 1 });
      // Deleting the assessment does not erase billable usage; the limit stays exhausted.
      const createdAssessment = [assessA, assessB].find(response => response.status === 201);
      const assessmentId = (await createdAssessment!.json() as { id: string }).id;
      expect((await call(ownerSession, `/api/orgs/${org.id}/assessments/${assessmentId}`, { confirm: true }, "DELETE")).status).toBe(200);
      expect((await call(adminSession, `/api/orgs/${org.id}/assessments`, configBody, "POST")).status).toBe(402);

      // Observation monthly limit: first observation succeeds, second is blocked.
      const ingest = (key: string, ip: string) => handlePlatformRequest(apiRequest(asset.ingestEndpoint, {
        body: { configuration: SAFE_CONFIG, summary: "contract observation" },
        headers: { Authorization: `Bearer ${asset.ingestToken}`, "Idempotency-Key": key, "cf-connecting-ip": ip },
        origin: false
      }), test.env, test.ctx as never);
      const firstObservation = await ingest("contract-obs-0001", "203.0.113.21");
      expect(firstObservation.status).toBe(201);
      // The monitoring-to-AI inventory mirror is explicitly linked and not double-counted.
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM ai_assets WHERE organization_id = ? AND monitoring_asset_id IS NOT NULL", org.id)[0].count).toBe(1);
      const usageAfterMirror = await (await call(ownerSession, `/api/orgs/${org.id}/usage`)).json() as { metrics: { assets: { used: number; limit: number } } };
      expect(usageAfterMirror.metrics.assets).toMatchObject({ used: 2, limit: 2 });
      const secondObservation = await ingest("contract-obs-0002", "203.0.113.22");
      expect(secondObservation.status).toBe(402);
      expect(test.db.query<{ total: number }>("SELECT COALESCE(SUM(quantity), 0) AS total FROM organization_usage_events WHERE organization_id = ? AND metric = 'monitoring_observations'", org.id)[0].total).toBe(2);
      // Idempotent replay of the first observation still deduplicates without extra usage.
      const replay = await ingest("contract-obs-0001", "203.0.113.23");
      expect(replay.status).toBe(200);
      expect(await replay.json()).toMatchObject({ deduplicated: true });

      // Direct database race protection: triggers reject extra usage even if application checks are bypassed.
      await expect(recordUsage(test.env, org.id, "assessments", "direct-race-0001")).resolves.toMatchObject({ ok: false, status: 402 });
      await expect(recordUsage(test.env, org.id, "monitoring_observations", "direct-race-0001")).resolves.toMatchObject({ ok: false, status: 402 });

      const summary = await (await call(ownerSession, `/api/orgs/${org.id}/usage`)).json() as { metrics: Record<string, { used: number; limit: number; remaining: number; overLimit: boolean }> };
      expect(summary.metrics.seats).toMatchObject({ used: 3, limit: 3, remaining: 0, overLimit: true });
      expect(summary.metrics.assets).toMatchObject({ used: 2, limit: 2, remaining: 0, overLimit: true });
      expect(summary.metrics.assessments).toMatchObject({ used: 1, limit: 1, remaining: 0, overLimit: true });
      expect(summary.metrics.monitoringObservations).toMatchObject({ used: 2, limit: 2, remaining: 0, overLimit: true });

      // Suspended and expired contracts block all metered operations and new seats/assets.
      expect((await platformContractCall(test, org.id, "PUT", { ...validContract, status: "suspended", seatLimit: 10 })).status).toBe(200);
      expect(await (await call(ownerSession, `/api/orgs/${org.id}/contract`)).json()).toMatchObject({ contract: { status: "suspended" }, usage: { status: "suspended" } });
      expect((await call(adminSession, `/api/orgs/${org.id}/assessments`, configBody, "POST")).status).toBe(403);
      expect((await call(ownerSession, `/api/orgs/${org.id}/monitoring/assets`, assetBody, "POST")).status).toBe(403);
      expect((await ingest("contract-obs-0003", "203.0.113.24")).status).toBe(403);
      expect((await scim(`${base}/Users`, { userName: "suspended.scim@example.test" }, "POST")).status).toBe(403);
      expect((await platformContractCall(test, org.id, "PUT", { ...validContract, status: "active", seatLimit: 10, effectiveFrom: 2_000_000_000 })).status).toBe(200);
      expect((await call(adminSession, `/api/orgs/${org.id}/assessments`, configBody, "POST")).status).toBe(403);

      // Removing the contract restores unlimited compatibility mode and logs the change.
      expect((await platformContractCall(test, org.id, "DELETE", { confirm: true })).status).toBe(200);
      expect(await (await call(ownerSession, `/api/orgs/${org.id}/contract`)).json()).toMatchObject({ configured: false, usage: { status: "unmanaged" } });
      expect((await call(adminSession, `/api/orgs/${org.id}/assessments`, configBody, "POST")).status).toBe(201);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'contract.removed'", org.id)[0].count).toBe(1);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM organization_usage_events WHERE organization_id = ?", org.id)[0].count).toBe(3);
    } finally {
      test.cleanup();
    }
  });
});
