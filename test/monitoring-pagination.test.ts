import { describe, expect, it } from "vitest";
import { runScheduledMonitoring } from "../src/monitoring";
import { createTestEnv, seedOrganization } from "./helpers/platform";

describe("scheduled monitoring pagination", () => {
  it("writes one completion record for every organization across tenant pages", async () => {
    const test = createTestEnv();
    const now = 1_900_000_000;
    try {
      for (let index = 0; index < 105; index += 1) {
        seedOrganization(test.db, { id: `monitor-page-${String(index).padStart(3, "0")}`, name: `Monitoring Page ${index}` });
      }
      const result = await runScheduledMonitoring(test.env, now);
      expect(result.ran).toBe(true);
      expect(result.failedOrganizations).toBe(0);
      expect(test.db.query<{ count: number }>(
        "SELECT COUNT(*) AS count FROM audit_logs WHERE event_type = 'monitoring.scheduled_check_completed' AND organization_id LIKE 'monitor-page-%'"
      )[0].count).toBe(105);
      const replay = await runScheduledMonitoring(test.env, now);
      expect(replay.ran).toBe(false);
    } finally {
      test.cleanup();
    }
  });
});
