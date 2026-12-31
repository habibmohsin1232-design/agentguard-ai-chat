import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import { createLocalDatabase, inspectSqliteDatabase } from "../scripts/lib/backup.mjs";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

describe("backup schema compatibility for migration 0010", () => {
  it("keeps schema version 8 when manual override columns are present", () => {
    const directory = mkdtempSync(join(tmpdir(), "agentguard-v10-backup-test-"));
    try {
      const path = createLocalDatabase(join(directory, "source.sqlite"));
      const db = new DatabaseSync(path, { readOnly: true });
      try {
        const columns = db.prepare("PRAGMA table_info(organization_members)").all().map((row: any) => row.name);
        expect(columns).toContain("manual_role_override");
        expect(columns).toContain("role_override");
        expect(columns).toContain("manual_override");
      } finally {
        db.close();
      }
      expect(inspectSqliteDatabase(path).schemaVersion).toBe(8);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
});