import { describe, expect, it } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { upsertAiIncident } from "../src/ai-incidents";
import { apiRequest, createTestEnv, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

describe("AI security text secret redaction", () => {
  it("redacts secret-like values from assets, MCP, policies, incidents and approvals before persistence", async () => {
    const test = createTestEnv();
    const owner = await seedUser(test.db, { email: "ai-redaction-owner@example.test" });
    const org = seedOrganization(test.db, { name: "AI Redaction Org" });
    seedMembership(test.db, org.id, owner.id, "owner");
    const session = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "ai-redaction-owner-session" });
    try {
      const assetResponse = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/ai/assets`, {
        method: "POST",
        session,
        body: {
          name: "Support Agent Bearer agm_abcdefghijklmnopqrstuvwxyz123456",
          assetKind: "ai_agent",
          vendor: "Vendor api_key=sk_live_12345678901234567890",
          dataClasses: ["customer_data"],
          capabilities: ["shell", "password=hunter2secretvalue"],
          metadata: { api_key: "sk_live_12345678901234567890" }
        }
      }), test.env, test.ctx as never);
      expect(assetResponse.status).toBe(201);
      const assetBody = await assetResponse.json() as { asset: { id: string; name: string; vendor: string; capabilities: string[]; metadata: Record<string, unknown> } };
      expect(assetBody.asset.name).not.toContain("agm_");
      expect(assetBody.asset.vendor).not.toContain("sk_live_");
      expect(assetBody.asset.capabilities.join(" ")).not.toContain("hunter2secretvalue");
      expect(assetBody.asset.metadata.api_key).toBe("[REDACTED]");
      const storedAsset = test.db.query<{ name: string; vendor: string; capabilities_json: string; metadata_json: string }>(
        "SELECT name, vendor, capabilities_json, metadata_json FROM ai_assets WHERE id = ?", assetBody.asset.id
      )[0];
      const storedAssetText = JSON.stringify(storedAsset);
      expect(storedAssetText).not.toContain("agm_abcdefghijklmnopqrstuvwxyz123456");
      expect(storedAssetText).not.toContain("sk_live_12345678901234567890");
      expect(storedAssetText).not.toContain("hunter2secretvalue");

      const badFingerprint = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/ai/assets`, {
        method: "POST", session,
        body: { name: "Unsafe fingerprint", assetKind: "ai_agent", fingerprint: "asset:api_key=sk_live_12345678901234567890" }
      }), test.env, test.ctx as never);
      expect(badFingerprint.status).toBe(400);

      const unsafeMcpEndpoint = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/ai/mcp`, {
        method: "POST", session,
        body: { name: "Unsafe endpoint", endpoint: "https://mcp.example.test/rpc?api_key=sk_live_12345678901234567890" }
      }), test.env, test.ctx as never);
      expect(unsafeMcpEndpoint.status).toBe(400);

      const mcpResponse = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/ai/mcp`, {
        method: "POST", session,
        body: {
          name: "Docs MCP Bearer agm_abcdefghijklmnopqrstuvwxyz123456",
          endpoint: "https://mcp.example.test/rpc",
          tools: ["read_file", "api_key=sk_live_12345678901234567890"],
          dataClasses: ["customer_data", "password=hunter2secretvalue"]
        }
      }), test.env, test.ctx as never);
      expect(mcpResponse.status).toBe(201);
      const mcpBody = await mcpResponse.json() as { mcpServer: { id: string; name: string; tools: string[]; dataClasses: string[] } };
      expect(mcpBody.mcpServer.name).not.toContain("agm_");
      expect(mcpBody.mcpServer.tools.join(" ")).not.toContain("sk_live_");
      expect(mcpBody.mcpServer.dataClasses.join(" ")).not.toContain("hunter2secretvalue");
      const storedMcp = test.db.query<{ name: string; endpoint: string; tools_json: string; data_classes_json: string }>(
        "SELECT name, endpoint, tools_json, data_classes_json FROM ai_mcp_servers WHERE id = ?", mcpBody.mcpServer.id
      )[0];
      expect(JSON.stringify(storedMcp)).not.toContain("agm_abcdefghijklmnopqrstuvwxyz123456");
      expect(JSON.stringify(storedMcp)).not.toContain("sk_live_12345678901234567890");
      expect(JSON.stringify(storedMcp)).not.toContain("hunter2secretvalue");

      const policyResponse = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/ai/policies`, {
        method: "POST", session,
        body: {
          name: "Policy password=hunter2secretvalue",
          policyType: "custom",
          description: "Bearer agm_abcdefghijklmnopqrstuvwxyz123456",
          rules: { api_key: "sk_live_12345678901234567890", note: "token=privatevalue123456" }
        }
      }), test.env, test.ctx as never);
      expect(policyResponse.status).toBe(201);
      const storedPolicy = test.db.query<{ name: string; description: string; rules_json: string }>(
        "SELECT name, description, rules_json FROM ai_policies WHERE organization_id = ?", org.id
      )[0];
      expect(JSON.stringify(storedPolicy)).not.toContain("hunter2secretvalue");
      expect(JSON.stringify(storedPolicy)).not.toContain("agm_abcdefghijklmnopqrstuvwxyz123456");
      expect(JSON.stringify(storedPolicy)).not.toContain("sk_live_12345678901234567890");
      expect(JSON.stringify(storedPolicy)).not.toContain("privatevalue123456");

      const incident = await upsertAiIncident(test.env, org.id, {
        dedupeKey: "incident-api_key=sk_live_12345678901234567890",
        title: "Incident Bearer agm_abcdefghijklmnopqrstuvwxyz123456",
        description: "password=hunter2secretvalue",
        category: "other",
        severity: "medium"
      });
      const investigation = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/ai/incidents/${incident.id}/investigate`, {
        method: "POST", session,
        body: { status: "investigating", note: "client_secret=privatevalue123456" }
      }), test.env, test.ctx as never);
      expect(investigation.status).toBe(200);
      const storedIncident = test.db.query<{ dedupe_key: string; title: string; description: string }>(
        "SELECT dedupe_key, title, description FROM ai_incidents WHERE id = ?", incident.id
      )[0];
      const storedHistory = test.db.query<{ note: string }>(
        "SELECT note FROM ai_incident_history WHERE incident_id = ? ORDER BY created_at DESC LIMIT 1", incident.id
      )[0];
      const incidentText = JSON.stringify({ ...storedIncident, ...storedHistory });
      expect(incidentText).not.toContain("sk_live_12345678901234567890");
      expect(incidentText).not.toContain("agm_abcdefghijklmnopqrstuvwxyz123456");
      expect(incidentText).not.toContain("hunter2secretvalue");
      expect(incidentText).not.toContain("privatevalue123456");

      const approvalResponse = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/ai/approvals`, {
        method: "POST", session,
        body: { action: "block", targetType: "asset", targetId: "api_key=sk_live_12345678901234567890", reason: "password=hunter2secretvalue" }
      }), test.env, test.ctx as never);
      expect(approvalResponse.status).toBe(201);
      const storedApproval = test.db.query<{ target_id: string; reason: string }>(
        "SELECT target_id, reason FROM ai_enforcement_approvals WHERE organization_id = ?", org.id
      )[0];
      expect(JSON.stringify(storedApproval)).not.toContain("sk_live_12345678901234567890");
      expect(JSON.stringify(storedApproval)).not.toContain("hunter2secretvalue");
    } finally {
      test.cleanup();
    }
  });

  it("redacts secrets when policy rules are updated", async () => {
    const test = createTestEnv();
    const owner = await seedUser(test.db, { email: "ai-policy-redaction@example.test" });
    const org = seedOrganization(test.db, { name: "AI Policy Redaction Org" });
    seedMembership(test.db, org.id, owner.id, "owner");
    const session = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "ai-policy-redaction-session" });
    try {
      const created = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/ai/policies`, {
        method: "POST", session, body: { name: "Policy", policyType: "custom" }
      }), test.env, test.ctx as never);
      expect(created.status).toBe(201);
      const policy = await created.json() as { policy: { id: string } };
      const updated = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/ai/policies/${policy.policy.id}`, {
        method: "PATCH", session,
        body: { rules: { refresh_token: "privatevalue123456", nested: { password: "hunter2secretvalue" } } }
      }), test.env, test.ctx as never);
      expect(updated.status).toBe(200);
      const stored = test.db.query<{ rules_json: string }>("SELECT rules_json FROM ai_policies WHERE id = ?", policy.policy.id)[0];
      expect(stored.rules_json).not.toContain("privatevalue123456");
      expect(stored.rules_json).not.toContain("hunter2secretvalue");
    } finally {
      test.cleanup();
    }
  });
});
