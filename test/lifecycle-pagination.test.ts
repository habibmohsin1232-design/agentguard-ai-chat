import { describe, expect, it } from "vitest";
import { runScheduledMaintenance } from "../src/lifecycle";
import { createTestEnv, seedMembership, seedOrganization, seedUser } from "./helpers/platform";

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
        seedMembership(test.db, org.id, user.id, "owner");
        test.db.execute(
          "INSERT INTO chat_conversations (id, organization_id, user_id, title, created_at, updated_at, expires_at) VALUES (?, ?, ?, 'old', ?, ?, ?)",
          `expired-chat-${index}`,
          org.id,
          user.id,
          now - 500 * 86400,
          now - 500 * 86400,
          now - 400 * 86400
        );
      }

      const result = await runScheduledMaintenance(test.env, now);

      expect(result.chatRemoved).toBe(205);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM chat_conversations WHERE organization_id IN (SELECT id FROM organizations WHERE id LIKE 'retention-page-%')")[0].count).toBe(0);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id IN (SELECT id FROM organizations WHERE id LIKE 'retention-page-%') AND event_type = 'data.scheduled_retention_purged'")[0].count).toBe(205);
    } finally {
      test.cleanup();
    }
  });
});
