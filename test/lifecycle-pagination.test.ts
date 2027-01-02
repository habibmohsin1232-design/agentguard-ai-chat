import { describe, expect, it } from "vitest";
import { runScheduledMaintenance } from "../src/lifecycle";
import { createTestEnv, seedOrganization, seedUser } from "./helpers/platform";

describe("scheduled retention pagination", () => {
  it("processes every organization across multiple stable keyset pages", async () => {
    const test = createTestEnv();
    const user = await seedUser(test.db, { email: "retention-page-user@example.test" });
    const now = Math.floor(Date.now() / 1000);
    const organizationIds: string[] = [];
    try {
      for (let index = 0; index < 205; index += 1) {
        const org = seedOrganization(test.db, { id: `retention-page-${String(index).padStart(3, "0")}`, name: `Retention Page ${index}` });
        organizationIds.push(org.id);
        test.db.execute(
          "INSERT INTO assessments (id, organization_id, created_by, outcome, severity, findings_json, rule_version, created_at) VALUES (?, ?, ?, 'configuration_risks_found', 'low', '[]', 'test-v1', ?)",
          `expired-assessment-${index}`,
          org.id,
          user.id,
          now - 400 * 86400
        );
      }

      const result = await runScheduledMaintenance(test.env, now);

      expect(result.assessmentsRemoved).toBe(205);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM assessments WHERE organization_id IN (SELECT id FROM organizations WHERE id LIKE 'retention-page-%')")[0].count).toBe(0);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id IN (SELECT id FROM organizations WHERE id LIKE 'retention-page-%') AND event_type = 'data.scheduled_retention_purged'")[0].count).toBe(205);
    } finally {
      test.cleanup();
    }
  });
});
