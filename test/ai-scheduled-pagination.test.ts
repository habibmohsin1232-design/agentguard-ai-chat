import { describe, expect, it } from "vitest";
import { runScheduledAiSecurity } from "../src/ai-runtime";
import { createTestEnv, seedOrganization } from "./helpers/platform";

describe("scheduled AI security pagination", () => {
  it("writes one sweep record for every organization across tenant pages", async () => {
    const test = createTestEnv();
    const now = 1_900_000_000;
    try {
      for (let index = 0; index < 105; index += 1) {
        seedOrganization(test.db, { id: `ai-page-${String(index).padStart(3, "0")}`, name: `AI Page ${index}` });
      }
      const result = await runScheduledAiSecurity(test.env, now);
      expect(result.ran).toBe(true);
      expect(result.failedOrganizations).toBe(0);
      expect(test.db.query<{ count: number }>(
        "SELECT COUNT(*) AS count FROM audit_logs WHERE event_type = 'ai.scheduled_sweep_completed' AND organization_id LIKE 'ai-page-%'"
      )[0].count).toBe(105);
      const replay = await runScheduledAiSecurity(test.env, now);
      expect(replay.ran).toBe(false);
    } finally {
      test.cleanup();
    }
  });
});
