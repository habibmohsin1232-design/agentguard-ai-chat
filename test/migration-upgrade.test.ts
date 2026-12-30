import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";

const MIGRATION_0001 = readFileSync("migrations/0001_platform.sql", "utf8");
const MIGRATION_0002 = readFileSync("migrations/0002_governance.sql", "utf8");
const MIGRATION_0003 = readFileSync("migrations/0003_operations.sql", "utf8");

function createDatabase(apply: string[] = [MIGRATION_0001]) {
	const db = new DatabaseSync(":memory:");
	db.exec("PRAGMA foreign_keys = ON;");
	for (const sql of apply) db.exec(sql);
	db.exec("PRAGMA foreign_keys = ON;");
	return db;
}

function rows(db: DatabaseSync, table: string, columns: string, orderBy = "id") {
	return db.prepare(`SELECT ${columns} FROM ${table} ORDER BY ${orderBy}`).all().map(row => ({ ...row }));
}

function tableNames(db: DatabaseSync) {
	return db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all().map(row => String(row.name));
}

function triggerNames(db: DatabaseSync) {
	return db.prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' ORDER BY name").all().map(row => String(row.name));
}

function integrity(db: DatabaseSync) {
	const row = db.prepare("PRAGMA integrity_check").get() as Record<string, unknown>;
	return Object.values(row)[0];
}

function foreignKeyViolations(db: DatabaseSync) {
	return db.prepare("PRAGMA foreign_key_check").all();
}

function seedRealisticData(db: DatabaseSync) {
	const now = 1_800_000_000;
	const insertUser = db.prepare("INSERT INTO users (id, email, display_name, password_hash, created_at) VALUES (?, ?, ?, ?, ?)");
	insertUser.run("u1", "owner@example.test", "Owner User", "pbkdf2-sha256$210000$salt1$hash1", now - 5000);
	insertUser.run("u2", "analyst@example.test", "Analyst User", "pbkdf2-sha256$210000$salt2$hash2", now - 4000);
	insertUser.run("u3", "other-owner@example.test", "Other Owner", "pbkdf2-sha256$210000$salt3$hash3", now - 3000);

	const insertOrg = db.prepare("INSERT INTO organizations (id, name, created_at) VALUES (?, ?, ?)");
	insertOrg.run("o1", "Existing Customer Org", now - 2000);
	insertOrg.run("o2", "Second Existing Org", now - 1500);

	const insertMember = db.prepare("INSERT INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)");
	insertMember.run("o1", "u1", "owner", now - 2000);
	insertMember.run("o1", "u2", "admin", now - 1900);
	insertMember.run("o2", "u3", "owner", now - 1500);

	const insertSession = db.prepare("INSERT INTO sessions (id, user_id, token_hash, csrf_hash, active_org_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)");
	insertSession.run("s1", "u1", "session-hash-1", "csrf-hash-1", "o1", now - 100, now + 600);
	insertSession.run("s2", "u2", "session-hash-2", "csrf-hash-2", "o1", now - 200, now - 10);

	const insertReset = db.prepare("INSERT INTO password_resets (id, user_id, token_hash, created_at, expires_at, used_at) VALUES (?, ?, ?, ?, ?, ?)");
	insertReset.run("r1", "u1", "reset-hash-1", now - 300, now + 1200, null);
	insertReset.run("r2", "u2", "reset-hash-2", now - 500, now - 1, now - 400);

	const insertInvite = db.prepare("INSERT INTO invitations (id, organization_id, email, role, invited_by, token_hash, created_at, expires_at, accepted_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)");
	insertInvite.run("i1", "o1", "pending@example.test", "analyst", "u1", "invite-hash-1", now - 800, now + 500000, null);
	insertInvite.run("i2", "o1", "accepted@example.test", "viewer", "u2", "invite-hash-2", now - 900, now + 400000, now - 700);
	insertInvite.run("i3", "o2", "other@example.test", "admin", "u3", "invite-hash-3", now - 700, now + 300000, null);

	const insertAssessment = db.prepare("INSERT INTO assessments (id, organization_id, created_by, outcome, severity, findings_json, rule_version, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
	insertAssessment.run("a1", "o1", "u2", "configuration_risks_found", "high", '{"outcome":"configuration_risks_found","checks":[{"id":"AUTH-001"}]}', "1.0", now - 600);
	insertAssessment.run("a2", "o1", "u1", "no_configuration_risks_detected", "low", '{"outcome":"no_configuration_risks_detected","checks":[]}', "1.0", now - 500);
	insertAssessment.run("a3", "o2", "u3", "inconclusive", "medium", '{"outcome":"inconclusive","checks":[]}', "1.0", now - 400);

	const insertAudit = db.prepare("INSERT INTO audit_logs (id, organization_id, actor_user_id, event_type, metadata_json, created_at) VALUES (?, ?, ?, ?, ?, ?)");
	insertAudit.run("l1", "o1", "u1", "organization.created", "{}", now - 2000);
	insertAudit.run("l2", "o1", "u2", "assessment.created", '{"assessment_id":"a1","severity":"high"}', now - 600);
	insertAudit.run("l3", "o2", "u3", "auth.login", "{}", now - 350);

	const insertRateLimit = db.prepare("INSERT INTO rate_limits (key_hash, window_start, count, expires_at) VALUES (?, ?, ?, ?)");
	insertRateLimit.run("rate-hash-1", 1_799_999_100, 7, now + 900);
	insertRateLimit.run("rate-hash-2", 1_799_998_200, 2, now + 100);
}

describe("migration 0001 to 0002 upgrade", () => {
	it("preserves all realistic platform rows and adds governance structures", () => {
		const db = createDatabase();
		try {
			seedRealisticData(db);
			const before = {
				users: rows(db, "users", "id, email, display_name, password_hash, created_at"),
				organizations: rows(db, "organizations", "id, name, created_at"),
				members: rows(db, "organization_members", "organization_id, user_id, role, joined_at", "organization_id, user_id"),
				sessions: rows(db, "sessions", "id, user_id, token_hash, csrf_hash, active_org_id, created_at, expires_at"),
				resets: rows(db, "password_resets", "id, user_id, token_hash, created_at, expires_at, used_at"),
				invitations: rows(db, "invitations", "id, organization_id, email, role, invited_by, token_hash, created_at, expires_at, accepted_at"),
				assessments: rows(db, "assessments", "id, organization_id, created_by, outcome, severity, findings_json, rule_version, created_at"),
				audit: rows(db, "audit_logs", "id, organization_id, actor_user_id, event_type, metadata_json, created_at"),
				rateLimits: rows(db, "rate_limits", "key_hash, window_start, count, expires_at", "key_hash, window_start")
			};
			db.exec(MIGRATION_0002);
			db.exec("PRAGMA foreign_keys = ON;");

			expect(rows(db, "users", "id, email, display_name, password_hash, created_at")).toEqual(before.users);
			expect(rows(db, "organizations", "id, name, created_at")).toEqual(before.organizations);
			expect(rows(db, "organization_members", "organization_id, user_id, role, joined_at", "organization_id, user_id")).toEqual(before.members);
			expect(rows(db, "sessions", "id, user_id, token_hash, csrf_hash, active_org_id, created_at, expires_at")).toEqual(before.sessions);
			expect(rows(db, "password_resets", "id, user_id, token_hash, created_at, expires_at, used_at")).toEqual(before.resets);
			expect(rows(db, "invitations", "id, organization_id, email, role, invited_by, token_hash, created_at, expires_at, accepted_at")).toEqual(before.invitations);
			expect(rows(db, "assessments", "id, organization_id, created_by, outcome, severity, findings_json, rule_version, created_at")).toEqual(before.assessments);
			expect(rows(db, "audit_logs", "id, organization_id, actor_user_id, event_type, metadata_json, created_at")).toEqual(before.audit);
			expect(rows(db, "rate_limits", "key_hash, window_start, count, expires_at", "key_hash, window_start")).toEqual(before.rateLimits);

			const organizations = db.prepare("SELECT id, assessment_retention_days FROM organizations ORDER BY id").all();
			expect(organizations).toEqual([
				{ id: "o1", assessment_retention_days: 365 },
				{ id: "o2", assessment_retention_days: 365 }
			]);
			expect(tableNames(db)).toEqual(expect.arrayContaining(["chat_conversations", "chat_messages", "assessments", "invitations", "audit_logs"]));
			const triggers = triggerNames(db);
			expect(triggers).toEqual(expect.arrayContaining(["audit_logs_no_update", "audit_logs_no_delete"]));
			expect(triggers).not.toContain("organization_owner_no_delete");
			expect(triggers).not.toContain("organization_owner_no_demotion");
			expect(integrity(db)).toBe("ok");
			expect(foreignKeyViolations(db)).toEqual([]);
		} finally {
			db.close();
		}
	});

	it("keeps governance triggers and foreign-key behavior correct after upgrade", () => {
		const db = createDatabase([MIGRATION_0001, MIGRATION_0002]);
		try {
			seedRealisticData(db);
			expect(() => db.prepare("UPDATE audit_logs SET event_type = 'tampered' WHERE id = ?").run("l1")).toThrow(/append-only/);
			expect(() => db.prepare("DELETE FROM audit_logs WHERE id = ?").run("l1")).toThrow(/append-only/);

			const now = 1_800_000_000;
			db.prepare("INSERT INTO chat_conversations (id, organization_id, user_id, title, created_at, updated_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
				.run("c1", "o1", "u2", "Existing chat", now, now, now + 3600);
			db.prepare("INSERT INTO chat_messages (id, conversation_id, organization_id, user_id, role, content, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
				.run("m1", "c1", "o1", "u2", "user", "Hello", now);

			db.prepare("DELETE FROM users WHERE id = ?").run("u2");
			const preservedAssessment = db.prepare("SELECT created_by FROM assessments WHERE id = ?").get("a1") as Record<string, unknown>;
			expect(preservedAssessment.created_by).toBeNull();
			const preservedInvitation = db.prepare("SELECT invited_by FROM invitations WHERE id = ?").get("i2") as Record<string, unknown>;
			expect(preservedInvitation.invited_by).toBeNull();
			const preservedAudit = db.prepare("SELECT actor_user_id FROM audit_logs WHERE id = ?").get("l2") as Record<string, unknown>;
			expect(preservedAudit.actor_user_id).toBeNull();
			expect(db.prepare("SELECT COUNT(*) AS count FROM chat_conversations WHERE id = ?").get("c1")).toEqual({ count: 0 });

			// Owner transfer is allowed, but the single-owner unique index remains enforced.
			db.prepare("UPDATE organization_members SET role = 'admin' WHERE organization_id = ? AND user_id = ?").run("o1", "u1");
			db.prepare("UPDATE organization_members SET role = 'owner' WHERE organization_id = ? AND user_id = ?").run("o1", "u1");
			db.prepare("INSERT INTO users (id, email, display_name, password_hash, created_at) VALUES (?, ?, ?, ?, ?)")
				.run("u4", "fourth@example.test", "Fourth User", "hash", now);
			db.prepare("INSERT INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, 'admin', ?)").run("o1", "u4", now);
			expect(() => db.prepare("UPDATE organization_members SET role = 'owner' WHERE organization_id = ? AND user_id = ?").run("o1", "u4")).toThrow();

			// Deleting an organization removes tenant rows and preserves append-only audit events.
			db.prepare("INSERT INTO assessments (id, organization_id, created_by, outcome, severity, findings_json, rule_version, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
				.run("a-extra", "o1", "u1", "no_configuration_risks_detected", "low", "{}", "1.0", now);
			db.prepare("DELETE FROM organizations WHERE id = ?").run("o1");
			expect(db.prepare("SELECT COUNT(*) AS count FROM organizations WHERE id = ?").get("o1")).toEqual({ count: 0 });
			expect(db.prepare("SELECT COUNT(*) AS count FROM assessments WHERE organization_id = ?").get("o1")).toEqual({ count: 0 });
			expect(db.prepare("SELECT COUNT(*) AS count FROM invitations WHERE organization_id = ?").get("o1")).toEqual({ count: 0 });
			expect((db.prepare("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ?").get("o1") as { count: number }).count).toBe(2);
			expect(integrity(db)).toBe("ok");
			expect(foreignKeyViolations(db)).toEqual([]);
		} finally {
			db.close();
		}
	});

	it("upgrades realistic 0001 data through 0002 to 0003 without data loss", () => {
		const db = createDatabase();
		try {
			seedRealisticData(db);
			const beforeUsers = rows(db, "users", "id, email, display_name, password_hash, created_at");
			const beforeAssessments = rows(db, "assessments", "id, organization_id, created_by, outcome, severity, findings_json, rule_version, created_at");
			const beforeAudit = rows(db, "audit_logs", "id, organization_id, actor_user_id, event_type, metadata_json, created_at");
			const beforeInvitations = rows(db, "invitations", "id, organization_id, email, role, invited_by, token_hash, created_at, expires_at, accepted_at");
			db.exec(MIGRATION_0002);
			db.exec(MIGRATION_0003);
			db.exec("PRAGMA foreign_keys = ON;");

			expect(rows(db, "users", "id, email, display_name, password_hash, created_at")).toEqual(beforeUsers);
			expect(rows(db, "assessments", "id, organization_id, created_by, outcome, severity, findings_json, rule_version, created_at")).toEqual(beforeAssessments);
			expect(rows(db, "audit_logs", "id, organization_id, actor_user_id, event_type, metadata_json, created_at")).toEqual(beforeAudit);
			expect(rows(db, "invitations", "id, organization_id, email, role, invited_by, token_hash, created_at, expires_at, accepted_at")).toEqual(beforeInvitations);
			const organizations = db.prepare("SELECT id, assessment_retention_days, chat_retention_days FROM organizations ORDER BY id").all();
			expect(organizations).toEqual([
				{ id: "o1", assessment_retention_days: 365, chat_retention_days: null },
				{ id: "o2", assessment_retention_days: 365, chat_retention_days: null }
			]);
			expect(tableNames(db)).toContain("audit_archives");
			expect(db.prepare("SELECT COUNT(*) AS count FROM audit_archives").get()).toEqual({ count: 0 });
			expect(triggerNames(db)).toEqual(expect.arrayContaining([
				"audit_logs_no_update",
				"audit_logs_no_delete",
				"audit_archives_no_update",
				"audit_archives_no_delete"
			]));
			expect(integrity(db)).toBe("ok");
			expect(foreignKeyViolations(db)).toEqual([]);
		} finally {
			db.close();
		}
	});

	it("enforces 0003 chat retention bounds and immutable audit archives", () => {
		const db = createDatabase([MIGRATION_0001, MIGRATION_0002, MIGRATION_0003]);
		try {
			seedRealisticData(db);
			expect(() => db.prepare("UPDATE organizations SET chat_retention_days = 0 WHERE id = 'o1'").run()).toThrow();
			expect(() => db.prepare("UPDATE organizations SET chat_retention_days = 366 WHERE id = 'o1'").run()).toThrow();
			db.prepare("UPDATE organizations SET chat_retention_days = 30 WHERE id = 'o1'").run();
			expect(db.prepare("SELECT chat_retention_days FROM organizations WHERE id = 'o1'").get()).toEqual({ chat_retention_days: 30 });

			const now = 1_800_000_000;
			db.prepare(
				"INSERT INTO audit_archives (id, organization_id, period_start, period_end, event_count, digest_sha256, entries_json, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
			).run("ar1", "o1", 0, now, 1, "digest", "[]", "u1", now);
			expect(() => db.prepare("UPDATE audit_archives SET digest_sha256 = 'changed' WHERE id = 'ar1'").run()).toThrow(/append-only/);
			expect(() => db.prepare("DELETE FROM audit_archives WHERE id = 'ar1'").run()).toThrow(/append-only/);
			// Deleting the creator nulls the reference without permitting any other archive update.
			db.prepare("INSERT INTO users (id, email, display_name, password_hash, created_at) VALUES (?, ?, ?, ?, ?)")
				.run("u-archive", "archive-creator@example.test", "Archive Creator", "hash", now);
			db.prepare("INSERT INTO audit_archives (id, organization_id, period_start, period_end, event_count, digest_sha256, entries_json, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
				.run("ar2", "o1", now, now + 100, 1, "digest-2", "[]", "u-archive", now);
			db.prepare("DELETE FROM users WHERE id = ?").run("u-archive");
			expect(db.prepare("SELECT created_by FROM audit_archives WHERE id = 'ar2'").get()).toEqual({ created_by: null });
			expect(() => db.prepare("UPDATE audit_archives SET created_by = 'u1' WHERE id = 'ar2'").run()).toThrow(/append-only/);
			expect(() => db.prepare("DELETE FROM audit_logs WHERE id = 'l1'").run()).toThrow(/append-only/);
			expect(integrity(db)).toBe("ok");
		} finally {
			db.close();
		}
	});
});
