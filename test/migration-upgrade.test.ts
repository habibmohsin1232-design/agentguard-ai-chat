import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";

const MIGRATION_0001 = readFileSync("migrations/0001_platform.sql", "utf8");
const MIGRATION_0002 = readFileSync("migrations/0002_governance.sql", "utf8");
const MIGRATION_0003 = readFileSync("migrations/0003_operations.sql", "utf8");
const MIGRATION_0004 = readFileSync("migrations/0004_enterprise.sql", "utf8");
const MIGRATION_0005 = readFileSync("migrations/0005_monitoring.sql", "utf8");
const MIGRATION_0006 = readFileSync("migrations/0006_enterprise_identity_contracts.sql", "utf8");
const MIGRATION_0007 = readFileSync("migrations/0007_admin_chat_audit_billing.sql", "utf8");
const MIGRATION_0008 = readFileSync("migrations/0008_organization_mfa_enforcement.sql", "utf8");
const MIGRATION_0009 = readFileSync("migrations/0009_scim_group_role_mappings.sql", "utf8");
const MIGRATION_0010 = readFileSync("migrations/0010_scim_manual_role_overrides.sql", "utf8");
const MIGRATION_0011 = readFileSync("migrations/0011_ai_security.sql", "utf8");
const MIGRATION_0012 = readFileSync("migrations/0012_tenant_integrity_and_siem_leases.sql", "utf8");
const MIGRATION_0013 = readFileSync("migrations/0013_combined_asset_entitlements.sql", "utf8");
const MIGRATION_0014 = readFileSync("migrations/0014_session_sso_provenance.sql", "utf8");
const ALL_MIGRATIONS = [MIGRATION_0001, MIGRATION_0002, MIGRATION_0003, MIGRATION_0004, MIGRATION_0005, MIGRATION_0006, MIGRATION_0007, MIGRATION_0008, MIGRATION_0009, MIGRATION_0010, MIGRATION_0011, MIGRATION_0012, MIGRATION_0013, MIGRATION_0014];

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

function columnNames(db: DatabaseSync, table: string) {
	return db.prepare(`PRAGMA table_info(${table})`).all().map(row => String(row.name));
}

function indexNames(db: DatabaseSync, table: string) {
	return db.prepare(`PRAGMA index_list(${table})`).all().map(row => String(row.name));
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

describe("migration 0004 enterprise and 0005 monitoring upgrades", () => {
	it("upgrades realistic 0001 data through 0002, 0003, 0004, and 0005 without data loss", () => {
		const db = createDatabase();
		try {
			seedRealisticData(db);
			const beforeUsers = rows(db, "users", "id, email, display_name, password_hash, created_at");
			const beforeOrganizations = rows(db, "organizations", "id, name, created_at");
			const beforeMembers = rows(db, "organization_members", "organization_id, user_id, role, joined_at", "organization_id, user_id");
			const beforeSessions = rows(db, "sessions", "id, user_id, token_hash, csrf_hash, active_org_id, created_at, expires_at");
			const beforeAssessments = rows(db, "assessments", "id, organization_id, created_by, outcome, severity, findings_json, rule_version, created_at");
			const beforeAudit = rows(db, "audit_logs", "id, organization_id, actor_user_id, event_type, metadata_json, created_at");
			const beforeInvitations = rows(db, "invitations", "id, organization_id, email, role, invited_by, token_hash, created_at, expires_at, accepted_at");

			db.exec(MIGRATION_0002);
			db.exec(MIGRATION_0003);
			db.exec(MIGRATION_0004);
			db.exec("PRAGMA foreign_keys = ON;");
			expect(tableNames(db)).toEqual(expect.arrayContaining([
				"organization_transfer_guards",
				"user_mfa",
				"mfa_recovery_codes",
				"mfa_challenges",
				"organization_sso_configs",
				"oidc_login_states",
				"sso_identities",
				"api_keys",
				"scim_tokens",
				"scim_identities",
				"security_event_outbox",
				"organization_siem_webhooks"
			]));
			expect(columnNames(db, "users")).toEqual(expect.arrayContaining(["disabled_at", "last_login_at"]));
			expect(columnNames(db, "sessions")).toEqual(expect.arrayContaining(["step_up_at"]));
			expect(columnNames(db, "audit_archives")).toEqual(expect.arrayContaining(["hmac_sha256"]));
			expect(indexNames(db, "api_keys")).toEqual(expect.arrayContaining(["api_keys_org_idx", "api_keys_hash_idx"]));
			expect(indexNames(db, "scim_tokens")).toEqual(expect.arrayContaining(["scim_tokens_org_idx"]));
			expect(indexNames(db, "scim_identities")).toEqual(expect.arrayContaining(["scim_identities_external_idx"]));
			expect(indexNames(db, "security_event_outbox")).toEqual(expect.arrayContaining(["security_event_outbox_due_idx", "security_event_outbox_org_idx"]));
			expect(indexNames(db, "audit_archives")).toEqual(expect.arrayContaining(["audit_archives_org_window_idx", "audit_archives_org_created_idx"]));
			expect(indexNames(db, "mfa_recovery_codes")).toEqual(expect.arrayContaining(["mfa_recovery_codes_user_idx"]));
			expect(indexNames(db, "oidc_login_states")).toEqual(expect.arrayContaining(["oidc_login_states_expiry_idx"]));
			expect(indexNames(db, "sso_identities")).toEqual(expect.arrayContaining(["sso_identities_user_org_idx"]));
			expect(triggerNames(db)).toEqual(expect.arrayContaining(["audit_archives_no_overlap", "audit_archives_no_update", "audit_archives_no_delete", "audit_logs_no_update", "audit_logs_no_delete"]));

			db.exec(MIGRATION_0005);
			db.exec("PRAGMA foreign_keys = ON;");
			expect(tableNames(db)).toEqual(expect.arrayContaining([
				"monitoring_assets",
				"monitoring_observations",
				"monitoring_incidents",
				"monitoring_incident_history"
			]));
			expect(columnNames(db, "organizations")).toEqual(expect.arrayContaining(["monitoring_retention_days"]));
			expect(indexNames(db, "monitoring_assets")).toEqual(expect.arrayContaining(["monitoring_assets_org_idx", "monitoring_assets_org_status_idx", "monitoring_assets_token_idx"]));
			expect(indexNames(db, "monitoring_observations")).toEqual(expect.arrayContaining(["monitoring_observations_asset_idx", "monitoring_observations_retention_idx"]));
			expect(indexNames(db, "monitoring_incidents")).toEqual(expect.arrayContaining(["monitoring_incidents_active_dedupe_idx", "monitoring_incidents_org_status_idx", "monitoring_incidents_asset_idx"]));
			expect(indexNames(db, "monitoring_incident_history")).toEqual(expect.arrayContaining(["monitoring_incident_history_incident_idx", "monitoring_incident_history_org_idx"]));

			expect(rows(db, "users", "id, email, display_name, password_hash, created_at")).toEqual(beforeUsers);
			expect(rows(db, "organizations", "id, name, created_at")).toEqual(beforeOrganizations);
			expect(rows(db, "organization_members", "organization_id, user_id, role, joined_at", "organization_id, user_id")).toEqual(beforeMembers);
			expect(rows(db, "sessions", "id, user_id, token_hash, csrf_hash, active_org_id, created_at, expires_at")).toEqual(beforeSessions);
			expect(rows(db, "assessments", "id, organization_id, created_by, outcome, severity, findings_json, rule_version, created_at")).toEqual(beforeAssessments);
			expect(rows(db, "audit_logs", "id, organization_id, actor_user_id, event_type, metadata_json, created_at")).toEqual(beforeAudit);
			expect(rows(db, "invitations", "id, organization_id, email, role, invited_by, token_hash, created_at, expires_at, accepted_at")).toEqual(beforeInvitations);
			const organizations = db.prepare("SELECT id, assessment_retention_days, chat_retention_days, monitoring_retention_days FROM organizations ORDER BY id").all();
			expect(organizations).toEqual([
				{ id: "o1", assessment_retention_days: 365, chat_retention_days: null, monitoring_retention_days: 90 },
				{ id: "o2", assessment_retention_days: 365, chat_retention_days: null, monitoring_retention_days: 90 }
			]);
			const users = db.prepare("SELECT id, disabled_at, last_login_at FROM users ORDER BY id").all();
			expect(users).toEqual([
				{ id: "u1", disabled_at: null, last_login_at: null },
				{ id: "u2", disabled_at: null, last_login_at: null },
				{ id: "u3", disabled_at: null, last_login_at: null }
			]);
			const sessions = db.prepare("SELECT id, step_up_at FROM sessions ORDER BY id").all();
			expect(sessions).toEqual([
				{ id: "s1", step_up_at: null },
				{ id: "s2", step_up_at: null }
			]);
			expect(integrity(db)).toBe("ok");
			expect(foreignKeyViolations(db)).toEqual([]);
		} finally {
			db.close();
		}
	});

	it("enforces enterprise constraints, archive integrity, and ownership invariants", () => {
		const db = createDatabase(ALL_MIGRATIONS);
		try {
			seedRealisticData(db);
			const now = 1_800_000_000;

			// Ownership: one owner per organization and only the fixed transfer guard id.
			expect(() => db.prepare("UPDATE organization_members SET role = 'owner' WHERE organization_id = 'o1' AND user_id = 'u2'").run()).toThrow();
			expect(() => db.prepare("INSERT INTO organization_transfer_guards (id, organization_id, actor_user_id, target_user_id, created_at) VALUES (2, 'o1', 'u1', 'u2', ?)").run(now)).toThrow();
			db.prepare("INSERT INTO organization_transfer_guards (id, organization_id, actor_user_id, target_user_id, created_at) VALUES (1, 'o1', 'u1', 'u2', ?)").run(now);
			db.prepare("DELETE FROM organization_transfer_guards WHERE id = 1").run();

			// MFA structures and checks.
			expect(() => db.prepare("INSERT INTO user_mfa (user_id, secret_encrypted, enabled, created_at, updated_at) VALUES ('u1', 'ciphertext', 2, ?, ?)").run(now, now)).toThrow();
			db.prepare("INSERT INTO user_mfa (user_id, secret_encrypted, enabled, created_at, updated_at) VALUES ('u1', 'ciphertext', 0, ?, ?)").run(now, now);
			expect(() => db.prepare("INSERT INTO mfa_recovery_codes (id, user_id, code_hash, created_at) VALUES ('rc1', 'u1', 'hash', ?)").run(now)).not.toThrow();
			expect(() => db.prepare("INSERT INTO mfa_recovery_codes (id, user_id, code_hash, created_at) VALUES ('rc2', 'u1', 'hash', ?)").run(now)).toThrow();
			expect(() => db.prepare("INSERT INTO mfa_challenges (id, user_id, token_hash, attempts, expires_at, created_at) VALUES ('mc1', 'u1', 'token', -1, ?, ?)").run(now, now)).toThrow();

			// OIDC state and identity uniqueness.
			db.prepare("INSERT INTO organization_sso_configs (organization_id, provider_name, issuer, client_id, client_secret_encrypted, created_at, updated_at) VALUES ('o1', 'Test IdP', 'https://idp.example.test', 'client', 'ciphertext', ?, ?)").run(now, now);
			expect(() => db.prepare("INSERT INTO organization_sso_configs (organization_id, provider_name, issuer, client_id, client_secret_encrypted, created_at, updated_at) VALUES ('o1', 'Duplicate', 'https://idp.example.test', 'client2', 'ciphertext', ?, ?)").run(now, now)).toThrow();
			db.prepare("INSERT INTO oidc_login_states (id, organization_id, state_hash, browser_hash, nonce, code_verifier_encrypted, redirect_uri, created_at, expires_at) VALUES ('st1', 'o1', 'state-hash', 'browser-hash', 'nonce', 'verifier', 'https://agentguard.test/api/auth/sso/callback', ?, ?)").run(now, now + 600);
			expect(() => db.prepare("INSERT INTO oidc_login_states (id, organization_id, state_hash, browser_hash, nonce, code_verifier_encrypted, redirect_uri, created_at, expires_at) VALUES ('st2', 'o1', 'state-hash', 'browser-hash-2', 'nonce', 'verifier', 'https://agentguard.test/api/auth/sso/callback', ?, ?)").run(now, now + 600)).toThrow();
			db.prepare("INSERT INTO sso_identities (id, user_id, organization_id, issuer, subject, email, created_at, last_login_at) VALUES ('si1', 'u1', 'o1', 'https://idp.example.test', 'subject-1', 'owner@example.test', ?, ?)").run(now, now);
			expect(() => db.prepare("INSERT INTO sso_identities (id, user_id, organization_id, issuer, subject, email, created_at, last_login_at) VALUES ('si2', 'u2', 'o1', 'https://idp.example.test', 'subject-1', 'analyst@example.test', ?, ?)").run(now, now)).toThrow();

			// API keys are hashed and unique.
			db.prepare("INSERT INTO api_keys (id, organization_id, name, key_prefix, token_hash, scopes_json, created_by, created_at, expires_at) VALUES ('ak1', 'o1', 'Key', 'prefix1', 'key-hash-1', '[\"org:read\"]', 'u1', ?, ?)").run(now, now + 3600);
			expect(() => db.prepare("INSERT INTO api_keys (id, organization_id, name, key_prefix, token_hash, scopes_json, created_by, created_at, expires_at) VALUES ('ak2', 'o1', 'Key 2', 'prefix2', 'key-hash-1', '[\"org:read\"]', 'u1', ?, ?)").run(now, now + 3600)).toThrow();

			// SCIM tokens and identities are tenant scoped.
			db.prepare("INSERT INTO scim_tokens (id, organization_id, name, token_prefix, token_hash, role, created_by, created_at) VALUES ('stok1', 'o1', 'SCIM', 'prefix1', 'scim-hash-1', 'viewer', 'u1', ?)").run(now);
			expect(() => db.prepare("INSERT INTO scim_tokens (id, organization_id, name, token_prefix, token_hash, role, created_by, created_at) VALUES ('stok2', 'o2', 'SCIM duplicate', 'prefix2', 'scim-hash-1', 'viewer', 'u3', ?)").run(now)).toThrow();
			db.prepare("INSERT INTO scim_identities (organization_id, user_id, external_id, user_name, created_at, updated_at) VALUES ('o1', 'u2', 'ext-1', 'analyst@example.test', ?, ?)").run(now, now);
			expect(() => db.prepare("INSERT INTO scim_identities (organization_id, user_id, external_id, user_name, created_at, updated_at) VALUES ('o1', 'u1', 'ext-2', 'analyst@example.test', ?, ?)").run(now, now)).toThrow();

			// Outbox status and attempt checks.
			expect(() => db.prepare("INSERT INTO security_event_outbox (id, organization_id, event_type, created_at, available_at, attempts, status) VALUES ('ob-bad', 'o1', 'auth.login', ?, ?, 0, 'unknown')").run(now, now)).toThrow();
			expect(() => db.prepare("INSERT INTO security_event_outbox (id, organization_id, event_type, created_at, available_at, attempts, status) VALUES ('ob-bad2', 'o1', 'auth.login', ?, ?, -1, 'pending')").run(now, now)).toThrow();
			db.prepare("INSERT INTO security_event_outbox (id, organization_id, event_type, created_at, available_at, attempts, max_attempts, status) VALUES ('ob1', 'o1', 'auth.login', ?, ?, 0, 5, 'pending')").run(now, now);

			// Audit archive tamper and overlap protections.
			db.prepare("INSERT INTO audit_archives (id, organization_id, period_start, period_end, event_count, digest_sha256, hmac_sha256, entries_json, created_by, created_at) VALUES ('ar1', 'o1', 100, 200, 1, 'digest-1', 'hmac-1', '[]', 'u1', ?)").run(now);
			expect(() => db.prepare("UPDATE audit_archives SET digest_sha256 = 'tampered' WHERE id = 'ar1'").run()).toThrow(/append-only/);
			expect(() => db.prepare("UPDATE audit_archives SET hmac_sha256 = 'tampered' WHERE id = 'ar1'").run()).toThrow(/append-only/);
			expect(() => db.prepare("DELETE FROM audit_archives WHERE id = 'ar1'").run()).toThrow(/append-only/);
			expect(() => db.prepare("INSERT INTO audit_archives (id, organization_id, period_start, period_end, event_count, digest_sha256, hmac_sha256, entries_json, created_by, created_at) VALUES ('ar-overlap', 'o1', 150, 250, 1, 'digest-2', 'hmac-2', '[]', 'u1', ?)").run(now)).toThrow(/overlap/);
			expect(() => db.prepare("INSERT INTO audit_archives (id, organization_id, period_start, period_end, event_count, digest_sha256, hmac_sha256, entries_json, created_by, created_at) VALUES ('ar2', 'o1', 200, 300, 1, 'digest-2', 'hmac-2', '[]', 'u1', ?)").run(now)).not.toThrow();
			expect(() => db.prepare("INSERT INTO audit_archives (id, organization_id, period_start, period_end, event_count, digest_sha256, hmac_sha256, entries_json, created_by, created_at) VALUES ('ar-dup', 'o1', 200, 300, 1, 'digest-3', 'hmac-3', '[]', 'u1', ?)").run(now)).toThrow();

			// Monitoring tenant foreign keys and deduplicated active incidents.
			db.prepare("INSERT INTO monitoring_assets (id, organization_id, name, asset_type, ingest_token_prefix, ingest_token_hash, created_by, created_at, updated_at) VALUES ('asset-1', 'o1', 'Agent One', 'ai_agent', 'agm_prefix', 'ingest-hash-1', 'u1', ?, ?)").run(now, now);
			db.prepare("INSERT INTO monitoring_assets (id, organization_id, name, asset_type, ingest_token_prefix, ingest_token_hash, created_by, created_at, updated_at) VALUES ('asset-2', 'o2', 'Agent Two', 'ai_agent', 'agm_prefix2', 'ingest-hash-2', 'u3', ?, ?)").run(now, now);
			expect(() => db.prepare("INSERT INTO monitoring_observations (id, organization_id, asset_id, idempotency_key, observed_at, received_at, source, observation_type, summary, outcome, severity, risk_score) VALUES ('obs-cross', 'o2', 'asset-1', 'idem-cross-0001', ?, ?, 'collector', 'security_signal', 'Cross tenant', 'inconclusive', 'low', 0)").run(now, now)).toThrow();
			expect(() => db.prepare("INSERT INTO monitoring_incidents (id, organization_id, asset_id, dedupe_key, title, description, severity, first_seen_at, last_seen_at, created_at, updated_at) VALUES ('inc-cross', 'o2', 'asset-1', 'AUTH-001', 'Cross tenant', 'Cross tenant', 'high', ?, ?, ?, ?)").run(now, now, now, now)).toThrow();
			db.prepare("INSERT INTO monitoring_observations (id, organization_id, asset_id, idempotency_key, observed_at, received_at, source, observation_type, summary, outcome, severity, risk_score) VALUES ('obs-1', 'o1', 'asset-1', 'idem-00001', ?, ?, 'collector', 'security_signal', 'Observation', 'inconclusive', 'low', 0)").run(now, now);
			expect(() => db.prepare("INSERT INTO monitoring_observations (id, organization_id, asset_id, idempotency_key, observed_at, received_at, source, observation_type, summary, outcome, severity, risk_score) VALUES ('obs-2', 'o1', 'asset-1', 'idem-00001', ?, ?, 'collector', 'security_signal', 'Replay', 'inconclusive', 'low', 0)").run(now, now)).toThrow();
			db.prepare("INSERT INTO monitoring_incidents (id, organization_id, asset_id, dedupe_key, title, description, severity, first_seen_at, last_seen_at, created_at, updated_at) VALUES ('inc-1', 'o1', 'asset-1', 'AUTH-001', 'Auth issue', 'Review auth.', 'high', ?, ?, ?, ?)").run(now, now, now, now);
			expect(() => db.prepare("INSERT INTO monitoring_incidents (id, organization_id, asset_id, dedupe_key, title, description, severity, first_seen_at, last_seen_at, created_at, updated_at) VALUES ('inc-2', 'o1', 'asset-1', 'AUTH-001', 'Duplicate active', 'Duplicate.', 'high', ?, ?, ?, ?)").run(now, now, now, now)).toThrow();
			db.prepare("UPDATE monitoring_incidents SET status = 'resolved', resolved_at = ? WHERE id = 'inc-1'").run(now);
			expect(() => db.prepare("INSERT INTO monitoring_incidents (id, organization_id, asset_id, dedupe_key, title, description, severity, first_seen_at, last_seen_at, created_at, updated_at) VALUES ('inc-2', 'o1', 'asset-1', 'AUTH-001', 'Recurring issue', 'Review auth again.', 'high', ?, ?, ?, ?)").run(now, now, now, now)).not.toThrow();
			db.prepare("INSERT INTO monitoring_incident_history (id, organization_id, incident_id, actor_user_id, action, note, created_at) VALUES ('mh1', 'o1', 'inc-1', 'u1', 'opened', 'Initial finding', ?)").run(now);
			expect(() => db.prepare("UPDATE organizations SET monitoring_retention_days = 0 WHERE id = 'o1'").run()).toThrow();
			expect(() => db.prepare("UPDATE organizations SET monitoring_retention_days = 3651 WHERE id = 'o1'").run()).toThrow();
			expect(integrity(db)).toBe("ok");
			expect(foreignKeyViolations(db)).toEqual([]);
		} finally {
			db.close();
		}
	});
});

describe("migration 0006 enterprise identity and contracts", () => {
	it("upgrades realistic 0001 data through 0006 without data loss", () => {
		const db = createDatabase();
		try {
			seedRealisticData(db);
			const beforeUsers = rows(db, "users", "id, email, display_name, password_hash, created_at");
			const beforeOrganizations = rows(db, "organizations", "id, name, created_at");
			const beforeMembers = rows(db, "organization_members", "organization_id, user_id, role, joined_at", "organization_id, user_id");
			const beforeAssessments = rows(db, "assessments", "id, organization_id, created_by, outcome, severity, findings_json, rule_version, created_at");
			const beforeAudit = rows(db, "audit_logs", "id, organization_id, actor_user_id, event_type, metadata_json, created_at");

			db.exec(MIGRATION_0002);
			db.exec(MIGRATION_0003);
			db.exec(MIGRATION_0004);
			db.exec(MIGRATION_0005);
			db.exec(MIGRATION_0006);
			db.exec("PRAGMA foreign_keys = ON;");

			expect(rows(db, "users", "id, email, display_name, password_hash, created_at")).toEqual(beforeUsers);
			expect(rows(db, "organizations", "id, name, created_at")).toEqual(beforeOrganizations);
			expect(rows(db, "organization_members", "organization_id, user_id, role, joined_at", "organization_id, user_id")).toEqual(beforeMembers);
			expect(rows(db, "assessments", "id, organization_id, created_by, outcome, severity, findings_json, rule_version, created_at")).toEqual(beforeAssessments);
			expect(rows(db, "audit_logs", "id, organization_id, actor_user_id, event_type, metadata_json, created_at")).toEqual(beforeAudit);

			expect(tableNames(db)).toEqual(expect.arrayContaining([
				"organization_saml_configs",
				"saml_login_states",
				"saml_cache",
				"scim_groups",
				"scim_group_members",
				"organization_contracts",
				"organization_usage_events"
			]));
			expect(columnNames(db, "sso_identities")).toEqual(expect.arrayContaining(["disabled_at"]));
			expect(triggerNames(db)).toEqual(expect.arrayContaining([
				"organization_usage_events_contract_active",
				"organization_usage_events_assessment_limit",
				"organization_usage_events_observation_limit",
				"organization_members_contract_active",
				"organization_members_seat_limit",
				"monitoring_assets_contract_active",
				"monitoring_assets_asset_limit"
			]));
			expect(integrity(db)).toBe("ok");
			expect(foreignKeyViolations(db)).toEqual([]);
		} finally {
			db.close();
		}
	});

	it("enforces 0006 SAML, SCIM Groups, contracts, usage limits, and triggers", () => {
		const db = createDatabase(ALL_MIGRATIONS);
		try {
			seedRealisticData(db);
			const now = 1_800_000_000;

			// SAML configuration and durable cache uniqueness.
			db.prepare("INSERT INTO organization_saml_configs (organization_id, provider_name, idp_entity_id, sso_url, idp_certificate, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
				.run("o1", "Test IdP", "https://idp.example.test", "https://idp.example.test/sso", "A".repeat(100), "u1", now, now);
			expect(() => db.prepare("INSERT INTO organization_saml_configs (organization_id, provider_name, idp_entity_id, sso_url, idp_certificate, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
				.run("o1", "Duplicate", "https://idp.example.test", "https://idp.example.test/sso", "B".repeat(100), "u1", now, now)).toThrow();
			db.prepare("INSERT INTO saml_login_states (id, organization_id, relay_state_hash, browser_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)")
				.run("sls1", "o1", "relay-hash-1", "browser-hash", now, now + 600);
			expect(() => db.prepare("INSERT INTO saml_login_states (id, organization_id, relay_state_hash, browser_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)")
				.run("sls2", "o1", "relay-hash-1", "browser-hash-2", now, now + 600)).toThrow();
			db.prepare("INSERT INTO saml_cache (organization_id, cache_key, value, created_at, expires_at) VALUES (?, ?, ?, ?, ?)")
				.run("o1", "cache-key-1", "value", now, now + 1000);
			expect(() => db.prepare("INSERT INTO saml_cache (organization_id, cache_key, value, created_at, expires_at) VALUES (?, ?, ?, ?, ?)")
				.run("o1", "cache-key-1", "value-2", now, now + 1000)).toThrow();

			// SCIM Groups and membership constraints.
			db.prepare("INSERT INTO scim_identities (organization_id, user_id, external_id, user_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
				.run("o1", "u2", "ext-group-user", "analyst@example.test", now, now);
			db.prepare("INSERT INTO scim_groups (organization_id, group_id, external_id, display_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
				.run("o1", "group-1", "ext-group-1", "Security Ops", now, now);
			expect(() => db.prepare("INSERT INTO scim_groups (organization_id, group_id, external_id, display_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
				.run("o1", "group-2", "ext-group-2", "Security Ops", now, now)).toThrow();
			expect(() => db.prepare("INSERT INTO scim_groups (organization_id, group_id, external_id, display_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
				.run("o1", "group-3", "ext-group-1", "Another Group", now, now)).toThrow();
			db.prepare("INSERT INTO scim_group_members (organization_id, group_id, user_id, created_at) VALUES (?, ?, ?, ?)")
				.run("o1", "group-1", "u2", now);
			expect(() => db.prepare("INSERT INTO scim_group_members (organization_id, group_id, user_id, created_at) VALUES (?, ?, ?, ?)")
				.run("o1", "group-1", "u999", now)).toThrow();
			expect(() => db.prepare("INSERT INTO scim_group_members (organization_id, group_id, user_id, created_at) VALUES (?, ?, ?, ?)")
				.run("o1", "missing-group", "u2", now)).toThrow();

			// Contract plan validation.
			expect(() => db.prepare("INSERT INTO organization_contracts (organization_id, contract_reference, plan_code, status, seat_limit, asset_limit, assessment_monthly_limit, observation_monthly_limit, effective_from, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
				.run("o1", "ENT-1", "free", "active", 5, 5, 5, 5, now, now, now)).toThrow();
			db.prepare("INSERT INTO organization_contracts (organization_id, contract_reference, plan_code, status, seat_limit, asset_limit, assessment_monthly_limit, observation_monthly_limit, effective_from, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
				.run("o1", "ENT-1", "enterprise_standard", "active", 2, 1, 1, 1, now - 1000, now, now);

			// Usage assessment limit trigger.
			db.prepare("INSERT INTO organization_usage_events (id, organization_id, metric, quantity, source_id, period_start, occurred_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
				.run("ue1", "o1", "assessments", 1, "src-1", now, now);
			expect(() => db.prepare("INSERT INTO organization_usage_events (id, organization_id, metric, quantity, source_id, period_start, occurred_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
				.run("ue2", "o1", "assessments", 1, "src-2", now, now)).toThrow(/entitlement_limit_exceeded/);
			expect(() => db.prepare("INSERT INTO organization_usage_events (id, organization_id, metric, quantity, source_id, period_start, occurred_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
				.run("ue3", "o1", "assessments", 1, "src-1", now, now)).toThrow();

			// Contract status trigger.
			db.prepare("UPDATE organization_contracts SET status = 'suspended' WHERE organization_id = 'o1'").run();
			expect(() => db.prepare("INSERT INTO organization_usage_events (id, organization_id, metric, quantity, source_id, period_start, occurred_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
				.run("ue4", "o1", "monitoring_observations", 1, "src-3", now, now)).toThrow(/contract_not_active/);
			db.prepare("UPDATE organization_contracts SET status = 'active' WHERE organization_id = 'o1'").run();

			// Seat limit trigger.
			db.prepare("DELETE FROM organization_contracts WHERE organization_id = 'o1'").run();
			db.prepare("INSERT INTO organization_contracts (organization_id, contract_reference, plan_code, status, seat_limit, asset_limit, assessment_monthly_limit, observation_monthly_limit, effective_from, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
				.run("o1", "ENT-2", "enterprise_standard", "active", 2, 1, 1, 1, now - 1000, now, now);
			db.prepare("INSERT INTO users (id, email, display_name, password_hash, created_at) VALUES (?, ?, ?, ?, ?)")
				.run("u-seat", "seat@example.test", "Seat User", "hash", now);
			expect(() => db.prepare("INSERT INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)")
				.run("o1", "u-seat", "viewer", now)).toThrow(/entitlement_limit_exceeded/);

			// Contract status blocks seats.
			db.prepare("UPDATE organization_contracts SET status = 'expired' WHERE organization_id = 'o1'").run();
			db.prepare("INSERT INTO users (id, email, display_name, password_hash, created_at) VALUES (?, ?, ?, ?, ?)")
				.run("u-seat2", "seat2@example.test", "Seat User 2", "hash", now);
			expect(() => db.prepare("INSERT INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)")
				.run("o1", "u-seat2", "viewer", now)).toThrow(/contract_not_active/);
			db.prepare("UPDATE organization_contracts SET status = 'active' WHERE organization_id = 'o1'").run();

			// Asset limit and contract status triggers.
			db.prepare("DELETE FROM organization_contracts WHERE organization_id = 'o1'").run();
			db.prepare("INSERT INTO organization_contracts (organization_id, contract_reference, plan_code, status, seat_limit, asset_limit, assessment_monthly_limit, observation_monthly_limit, effective_from, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
				.run("o1", "ENT-3", "enterprise_standard", "active", 10, 1, 1, 1, now - 1000, now, now);
			db.prepare("INSERT INTO monitoring_assets (id, organization_id, name, asset_type, ingest_token_prefix, ingest_token_hash, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
				.run("asset-1", "o1", "Agent One", "ai_agent", "prefix", "hash", "u1", now, now);
			expect(() => db.prepare("INSERT INTO monitoring_assets (id, organization_id, name, asset_type, ingest_token_prefix, ingest_token_hash, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
				.run("asset-2", "o1", "Agent Two", "ai_agent", "prefix2", "hash2", "u1", now, now)).toThrow(/entitlement_limit_exceeded/);
			db.prepare("UPDATE organization_contracts SET status = 'suspended' WHERE organization_id = 'o1'").run();
			expect(() => db.prepare("INSERT INTO monitoring_assets (id, organization_id, name, asset_type, ingest_token_prefix, ingest_token_hash, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
				.run("asset-3", "o1", "Agent Three", "ai_agent", "prefix3", "hash3", "u1", now, now)).toThrow(/contract_not_active/);

			expect(integrity(db)).toBe("ok");
			expect(foreignKeyViolations(db)).toEqual([]);
		} finally {
			db.close();
		}
	});
});

describe("migration 0008 organization MFA enforcement", () => {
	it("adds a default-off require_mfa flag without changing existing organization rows", () => {
		const db = createDatabase();
		try {
			seedRealisticData(db);
			for (const sql of [MIGRATION_0002, MIGRATION_0003, MIGRATION_0004, MIGRATION_0005, MIGRATION_0006, MIGRATION_0007, MIGRATION_0008]) db.exec(sql);
			db.exec("PRAGMA foreign_keys = ON;");
			expect(columnNames(db, "organizations")).toEqual(expect.arrayContaining(["require_mfa"]));
			const organizations = db.prepare("SELECT id, require_mfa FROM organizations ORDER BY id").all();
			expect(organizations).toEqual([
				{ id: "o1", require_mfa: 0 },
				{ id: "o2", require_mfa: 0 }
			]);
			db.prepare("UPDATE organizations SET require_mfa = 1 WHERE id = 'o1'").run();
			expect(db.prepare("SELECT require_mfa FROM organizations WHERE id = 'o1'").get()).toEqual({ require_mfa: 1 });
			expect(() => db.prepare("UPDATE organizations SET require_mfa = 2 WHERE id = 'o1'").run()).toThrow();
			expect(integrity(db)).toBe("ok");
			expect(foreignKeyViolations(db)).toEqual([]);
		} finally {
			db.close();
		}
	});
});

describe("migration 0011 AI security platform", () => {
	it("creates organization-scoped AI security tables with tenant isolation and dedupe guards", () => {
		const db = createDatabase(ALL_MIGRATIONS);
		try {
			seedRealisticData(db);
			const now = 1_800_000_000;
			expect(tableNames(db)).toEqual(expect.arrayContaining([
				"ai_assets",
				"ai_security_findings",
				"ai_mcp_servers",
				"ai_traces",
				"ai_trace_steps",
				"ai_inspections",
				"ai_policies",
				"ai_incidents",
				"ai_incident_history",
				"ai_gateway_config",
				"ai_enforcement_approvals"
			]));
			expect(columnNames(db, "organizations")).toEqual(expect.arrayContaining(["ai_security_retention_days"]));
			expect(db.prepare("SELECT ai_security_retention_days FROM organizations WHERE id = 'o1'").get()).toEqual({ ai_security_retention_days: 180 });
			expect(() => db.prepare("UPDATE organizations SET ai_security_retention_days = 0 WHERE id = 'o1'").run()).toThrow();
			expect(() => db.prepare("UPDATE organizations SET ai_security_retention_days = 4000 WHERE id = 'o1'").run()).toThrow();

			// AI assets are unique per organization and fingerprint.
			db.prepare("INSERT INTO ai_assets (id, organization_id, fingerprint, name, asset_kind, first_seen_at, last_seen_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
				.run("aiasset1", "o1", "agent:one", "Agent One", "ai_agent", now, now, now, now);
			expect(() => db.prepare("INSERT INTO ai_assets (id, organization_id, fingerprint, name, asset_kind, first_seen_at, last_seen_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
				.run("aiasset-dup", "o1", "agent:one", "Agent Dup", "ai_agent", now, now, now, now)).toThrow();
			expect(() => db.prepare("INSERT INTO ai_assets (id, organization_id, fingerprint, name, asset_kind, first_seen_at, last_seen_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
				.run("aiasset-bad-kind", "o1", "agent:bad", "Bad", "not_a_kind", now, now, now, now)).toThrow();

			// Findings must reference an asset in the same organization.
			db.prepare("INSERT INTO ai_security_findings (id, organization_id, asset_id, rule_id, category, title, severity, first_seen_at, last_seen_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
				.run("aifind1", "o1", "aiasset1", "AI-SHADOW-001", "posture", "Shadow AI", "high", now, now, now, now);
			expect(() => db.prepare("INSERT INTO ai_security_findings (id, organization_id, asset_id, rule_id, category, title, severity, first_seen_at, last_seen_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
				.run("aifind-x", "o2", "aiasset1", "AI-SHADOW-001", "posture", "Cross tenant", "high", now, now, now, now)).toThrow();
			expect(() => db.prepare("INSERT INTO ai_security_findings (id, organization_id, asset_id, rule_id, category, title, severity, first_seen_at, last_seen_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
				.run("aifind-dup", "o1", "aiasset1", "AI-SHADOW-001", "posture", "Duplicate rule", "high", now, now, now, now)).toThrow();

			// MCP servers are unique per organization and endpoint.
			db.prepare("INSERT INTO ai_mcp_servers (id, organization_id, name, endpoint, first_seen_at, last_seen_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
				.run("mcp1", "o1", "GitHub MCP", "https://mcp.example.test/github", now, now, now, now);
			expect(() => db.prepare("INSERT INTO ai_mcp_servers (id, organization_id, name, endpoint, first_seen_at, last_seen_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
				.run("mcp-dup", "o1", "Duplicate", "https://mcp.example.test/github", now, now, now, now)).toThrow();

			// Traces are unique per organization and reference, steps per trace and index.
			db.prepare("INSERT INTO ai_traces (id, organization_id, trace_ref, started_at, created_at) VALUES (?, ?, ?, ?, ?)")
				.run("trace1", "o1", "trace-ref-1", now, now);
			expect(() => db.prepare("INSERT INTO ai_traces (id, organization_id, trace_ref, started_at, created_at) VALUES (?, ?, ?, ?, ?)")
				.run("trace-dup", "o1", "trace-ref-1", now, now)).toThrow();
			db.prepare("INSERT INTO ai_trace_steps (id, organization_id, trace_id, step_index, step_type, name, occurred_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
				.run("step1", "o1", "trace1", 0, "tool_call", "delete_repo", now);
			expect(() => db.prepare("INSERT INTO ai_trace_steps (id, organization_id, trace_id, step_index, step_type, name, occurred_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
				.run("step-dup", "o1", "trace1", 0, "tool_call", "dup", now)).toThrow();
			expect(() => db.prepare("INSERT INTO ai_trace_steps (id, organization_id, trace_id, step_index, step_type, name, occurred_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
				.run("step-cross", "o2", "trace1", 1, "tool_call", "cross", now)).toThrow();

			// Inspections are idempotent per organization.
			db.prepare("INSERT INTO ai_inspections (id, organization_id, idempotency_key, direction, severity, created_at) VALUES (?, ?, ?, ?, ?, ?)")
				.run("insp1", "o1", "idem-key-0001", "prompt", "high", now);
			expect(() => db.prepare("INSERT INTO ai_inspections (id, organization_id, idempotency_key, direction, severity, created_at) VALUES (?, ?, ?, ?, ?, ?)")
				.run("insp-dup", "o1", "idem-key-0001", "prompt", "high", now)).toThrow();
			expect(() => db.prepare("INSERT INTO ai_inspections (id, organization_id, idempotency_key, direction, severity, created_at) VALUES (?, ?, ?, ?, ?, ?)")
				.run("insp-bad-dir", "o1", "idem-key-0002", "not_a_direction", "high", now)).toThrow();

			// Policies are unique per organization and validated.
			db.prepare("INSERT INTO ai_policies (id, organization_id, name, policy_type, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
				.run("pol1", "o1", "Block prompt injection", "prompt_injection", now, now);
			expect(() => db.prepare("INSERT INTO ai_policies (id, organization_id, name, policy_type, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
				.run("pol-dup", "o1", "Block prompt injection", "prompt_injection", now, now)).toThrow();
			expect(() => db.prepare("INSERT INTO ai_policies (id, organization_id, name, policy_type, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
				.run("pol-bad", "o1", "Bad type", "not_a_type", now, now)).toThrow();

			// Only one active incident per organization and dedupe key.
			db.prepare("INSERT INTO ai_incidents (id, organization_id, dedupe_key, title, category, severity, first_seen_at, last_seen_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
				.run("inc1", "o1", "prompt-injection:asset1", "Injection attempt", "prompt_injection", "high", now, now, now, now);
			expect(() => db.prepare("INSERT INTO ai_incidents (id, organization_id, dedupe_key, title, category, severity, first_seen_at, last_seen_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
				.run("inc-dup", "o1", "prompt-injection:asset1", "Duplicate", "prompt_injection", "high", now, now, now, now)).toThrow();
			db.prepare("UPDATE ai_incidents SET status = 'resolved' WHERE id = 'inc1'").run();
			expect(() => db.prepare("INSERT INTO ai_incidents (id, organization_id, dedupe_key, title, category, severity, first_seen_at, last_seen_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
				.run("inc2", "o1", "prompt-injection:asset1", "Reopened", "prompt_injection", "high", now, now, now, now)).not.toThrow();
			db.prepare("INSERT INTO ai_incident_history (id, organization_id, incident_id, action, created_at) VALUES (?, ?, ?, ?, ?)")
				.run("inch1", "o1", "inc1", "opened", now);
			expect(() => db.prepare("INSERT INTO ai_incident_history (id, organization_id, incident_id, action, created_at) VALUES (?, ?, ?, ?, ?)")
				.run("inch-bad", "o1", "inc1", "not_an_action", now)).toThrow();

			// Gateway configuration is one row per organization.
			db.prepare("INSERT INTO ai_gateway_config (organization_id, created_at, updated_at) VALUES (?, ?, ?)").run("o1", now, now);
			expect(() => db.prepare("INSERT INTO ai_gateway_config (organization_id, created_at, updated_at) VALUES (?, ?, ?)").run("o1", now, now)).toThrow();

			// Enforcement approvals are organization scoped and validated.
			db.prepare("INSERT INTO ai_enforcement_approvals (id, organization_id, action, target_type, target_id, requested_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
				.run("appr1", "o1", "block", "asset", "aiasset1", now, now, now);
			expect(() => db.prepare("INSERT INTO ai_enforcement_approvals (id, organization_id, action, target_type, target_id, requested_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
				.run("appr-bad", "o1", "not_an_action", "asset", "aiasset1", now, now, now)).toThrow();

			// Deleting the organization cascades AI security rows.
			expect(db.prepare("DELETE FROM organizations WHERE id = 'o1'").run().changes).toBe(1);
			expect(db.prepare("SELECT COUNT(*) AS count FROM ai_assets WHERE organization_id = 'o1'").get()).toEqual({ count: 0 });
			expect(db.prepare("SELECT COUNT(*) AS count FROM ai_incidents WHERE organization_id = 'o1'").get()).toEqual({ count: 0 });
			expect(integrity(db)).toBe("ok");
			expect(foreignKeyViolations(db)).toEqual([]);
		} finally {
			db.close();
		}
	});
});

describe("migration 0009 SCIM group role mappings", () => {
	it("backfills base roles and enforces mapping constraints and tenant cascades", () => {
		const db = createDatabase(ALL_MIGRATIONS.slice(0, 8));
		try {
			seedRealisticData(db);
			const now = 1_800_000_000;
			db.prepare("UPDATE organization_members SET role = 'analyst' WHERE organization_id = 'o1' AND user_id = 'u2'").run();
			db.prepare("INSERT INTO scim_identities (organization_id, user_id, external_id, user_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
				.run("o1", "u2", "ext-backfill", "analyst@example.test", now, now);
			db.prepare("INSERT INTO scim_identities (organization_id, user_id, external_id, user_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
				.run("o2", "u3", "ext-other", "other-owner@example.test", now, now);
			db.exec(MIGRATION_0009);
			db.exec("PRAGMA foreign_keys = ON;");
			expect(tableNames(db)).toEqual(expect.arrayContaining(["scim_group_role_mappings"]));
			expect(columnNames(db, "scim_identities")).toEqual(expect.arrayContaining(["base_role"]));
			expect(db.prepare("SELECT user_id, base_role FROM scim_identities ORDER BY organization_id, user_id").all()).toEqual([
				{ user_id: "u2", base_role: "analyst" },
				{ user_id: "u3", base_role: "viewer" }
			]);
			expect(() => db.prepare("UPDATE scim_identities SET base_role = 'admin' WHERE organization_id = 'o1' AND user_id = 'u2'").run()).toThrow();
			expect(() => db.prepare("UPDATE scim_identities SET base_role = 'owner' WHERE organization_id = 'o1' AND user_id = 'u2'").run()).toThrow();
			db.prepare("INSERT INTO scim_groups (organization_id, group_id, external_id, display_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
				.run("o1", "group-1", "ext-group-1", "Admins", now, now);
			db.prepare("INSERT INTO scim_groups (organization_id, group_id, external_id, display_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
				.run("o2", "group-2", "ext-group-2", "Admins", now, now);
			db.prepare("INSERT INTO scim_group_role_mappings (organization_id, group_id, role, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
				.run("o1", "group-1", "admin", "u1", now, now);
			expect(() => db.prepare("INSERT INTO scim_group_role_mappings (organization_id, group_id, role, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
				.run("o1", "group-1", "owner", "u1", now, now)).toThrow();
			expect(() => db.prepare("INSERT INTO scim_group_role_mappings (organization_id, group_id, role, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
				.run("o1", "group-2", "admin", "u1", now, now)).toThrow();
			expect(() => db.prepare("INSERT INTO scim_group_role_mappings (organization_id, group_id, role, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
				.run("o1", "group-1", "analyst", "u1", now, now)).toThrow();
			db.prepare("DELETE FROM scim_groups WHERE organization_id = 'o1' AND group_id = 'group-1'").run();
			expect(db.prepare("SELECT COUNT(*) AS count FROM scim_group_role_mappings WHERE organization_id = 'o1'").get()).toEqual({ count: 0 });
			expect(integrity(db)).toBe("ok");
			expect(foreignKeyViolations(db)).toEqual([]);
		} finally {
			db.close();
		}
	});
});


describe("migration 0013 combined enterprise asset entitlements", () => {
	it("counts monitoring and discovered AI assets together without double-counting monitoring mirrors", () => {
		const db = createDatabase(ALL_MIGRATIONS.slice(0, 12));
		try {
			seedRealisticData(db);
			const now = 1_800_000_000;
			const contract = db.prepare(
				"INSERT INTO organization_contracts (organization_id, contract_reference, plan_code, status, seat_limit, asset_limit, assessment_monthly_limit, observation_monthly_limit, effective_from, created_by, created_at, updated_at) VALUES (?, ?, 'enterprise_standard', 'active', 10, ?, 10, 10, ?, ?, ?, ?)"
			);
			contract.run("o1", "ENT-O1", 2, now - 1000, "u1", now, now);
			contract.run("o2", "ENT-O2", 1, now - 1000, "u3", now, now);

			db.prepare(
				"INSERT INTO ai_assets (id, organization_id, fingerprint, name, asset_kind, discovery_source, first_seen_at, last_seen_at, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, 'ai_agent', 'manual', ?, ?, ?, ?, ?)"
			).run("ai-standalone-o1", "o1", "fingerprint-o1", "Standalone AI Agent", now, now, "u1", now, now);

			db.prepare(
				"INSERT INTO monitoring_assets (id, organization_id, name, asset_type, ingest_token_prefix, ingest_token_hash, created_by, created_at, updated_at) VALUES (?, ?, ?, 'ai_agent', ?, ?, ?, ?, ?)"
			).run("monitor-o1", "o1", "Monitoring Asset", "pref-o1", "hash-o1", "u1", now, now);

			// Legacy mirror row is linked by migration 0013 without changing its identity.
			db.prepare(
				"INSERT INTO ai_assets (id, organization_id, fingerprint, name, asset_kind, discovery_source, first_seen_at, last_seen_at, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, 'ai_agent', 'collector', ?, ?, NULL, ?, ?)"
			).run("ai-mirror-o1", "o1", "monitoring-asset:monitor-o1", "Monitoring Mirror", now, now, now, now);

			db.prepare(
				"INSERT INTO ai_assets (id, organization_id, fingerprint, name, asset_kind, discovery_source, first_seen_at, last_seen_at, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, 'ai_agent', 'manual', ?, ?, ?, ?, ?)"
			).run("ai-standalone-o2", "o2", "fingerprint-o2", "Second Org AI Agent", now, now, "u3", now, now);

			db.exec(MIGRATION_0013);
			expect(columnNames(db, "ai_assets")).toContain("monitoring_asset_id");
			expect(db.prepare("SELECT monitoring_asset_id FROM ai_assets WHERE id = 'ai-mirror-o1'").get()).toMatchObject({ monitoring_asset_id: "monitor-o1" });
			expect(triggerNames(db)).toEqual(expect.arrayContaining([
				"monitoring_assets_asset_limit",
				"ai_assets_contract_active",
				"ai_assets_asset_limit",
				"ai_assets_asset_limit_update",
				"ai_assets_monitoring_asset_reference_insert"
			]));

			// o1 has two billable assets (one monitoring + one standalone AI); its mirror is free.
			expect(() => db.prepare(
				"INSERT INTO ai_assets (id, organization_id, fingerprint, name, asset_kind, first_seen_at, last_seen_at, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, 'ai_agent', ?, ?, ?, ?, ?)"
			).run("ai-over-limit-o1", "o1", "fingerprint-o1-over", "Over Limit AI", now, now, "u1", now, now)).toThrow(/entitlement_limit_exceeded/);

			expect(() => db.prepare(
				"INSERT INTO monitoring_assets (id, organization_id, name, asset_type, ingest_token_prefix, ingest_token_hash, created_by, created_at, updated_at) VALUES (?, ?, ?, 'ai_agent', ?, ?, ?, ?, ?)"
			).run("monitor-o1-over", "o1", "Over Limit Monitoring", "pref-o1-over", "hash-o1-over", "u1", now, now)).toThrow(/entitlement_limit_exceeded/);

			// o2 already uses its only slot for AI inventory, so a monitoring asset is rejected too.
			expect(() => db.prepare(
				"INSERT INTO monitoring_assets (id, organization_id, name, asset_type, ingest_token_prefix, ingest_token_hash, created_by, created_at, updated_at) VALUES (?, ?, ?, 'ai_agent', ?, ?, ?, ?, ?)"
			).run("monitor-o2-over", "o2", "Over Limit Monitoring", "pref-o2", "hash-o2", "u3", now, now)).toThrow(/entitlement_limit_exceeded/);

			// Mirror relationships cannot cross organizations.
			expect(() => db.prepare("UPDATE ai_assets SET monitoring_asset_id = 'monitor-o1' WHERE id = 'ai-standalone-o2'").run()).toThrow(/tenant_mismatch/);
			expect(integrity(db)).toBe("ok");
			expect(foreignKeyViolations(db)).toEqual([]);
		} finally {
			db.close();
		}
	});
});

describe("migration 0012 tenant integrity and SIEM leases", () => {
	it("rejects cross-organization parent and member references without breaking valid tenants", () => {
		const db = createDatabase(ALL_MIGRATIONS);
		try {
			seedRealisticData(db);
			const now = 1_800_000_000;
			expect(columnNames(db, "security_event_outbox")).toContain("lease_token");
			expect(triggerNames(db)).toEqual(expect.arrayContaining([
				"tenant_guard_sessions_active_org_insert",
				"tenant_guard_sessions_active_org_update",
				"tenant_guard_chat_messages_parent_insert",
				"tenant_guard_monitoring_incident_history_parent_insert",
				"tenant_guard_ai_incident_history_parent_insert",
				"tenant_guard_ai_enforcement_approvals_references_insert"
			]));
			expect(() => db.prepare("UPDATE sessions SET active_org_id = 'o2' WHERE id = 's1'").run()).toThrow(/tenant_mismatch/);
			expect(() => db.prepare("INSERT INTO invitations (id, organization_id, email, role, invited_by, token_hash, created_at, expires_at) VALUES ('bad-invite', 'o1', 'x@example.test', 'viewer', 'u3', 'bad-invite-token', ?, ?)").run(now, now + 1000)).toThrow(/tenant_mismatch/);
			expect(() => db.prepare("INSERT INTO assessments (id, organization_id, created_by, outcome, severity, findings_json, rule_version, created_at) VALUES ('bad-assessment', 'o1', 'u3', 'inconclusive', 'low', '{}', '1', ?)").run(now)).toThrow(/tenant_mismatch/);
			expect(() => db.prepare("INSERT INTO chat_conversations (id, organization_id, user_id, title, created_at, updated_at, expires_at) VALUES ('bad-chat', 'o1', 'u3', 'Cross-tenant', ?, ?, ?)").run(now, now, now + 1000)).toThrow(/tenant_mismatch/);
			expect(() => db.prepare("INSERT INTO sso_identities (id, user_id, organization_id, issuer, subject, email, created_at, last_login_at) VALUES ('bad-sso', 'u3', 'o1', 'https://idp.example.test', 'cross-org-subject', 'other-owner@example.test', ?, ?)").run(now, now)).toThrow(/tenant_mismatch/);
			expect(() => db.prepare("INSERT INTO security_event_outbox (id, organization_id, actor_user_id, event_type, created_at, available_at) VALUES ('bad-outbox', 'o1', 'u3', 'auth.login', ?, ?)").run(now, now)).toThrow(/tenant_mismatch/);
			db.prepare("INSERT INTO monitoring_assets (id, organization_id, name, asset_type, ingest_token_prefix, ingest_token_hash, created_by, created_at, updated_at) VALUES ('asset-tenant-1', 'o1', 'Tenant One', 'ai_agent', 'prefix1', 'tenant-hash-1', 'u1', ?, ?)").run(now, now);
			db.prepare("INSERT INTO monitoring_observations (id, organization_id, asset_id, idempotency_key, observed_at, received_at, source, observation_type, summary, outcome, severity, risk_score) VALUES ('obs-tenant-1', 'o1', 'asset-tenant-1', 'tenant-idem-0001', ?, ?, 'collector', 'health_check', 'Healthy', 'no_configuration_risks_detected', 'low', 0)").run(now, now);
			db.prepare("INSERT INTO monitoring_incidents (id, organization_id, asset_id, dedupe_key, title, description, severity, first_seen_at, last_seen_at, last_observation_id, created_at, updated_at) VALUES ('inc-tenant-1', 'o1', 'asset-tenant-1', 'tenant-key-1', 'Tenant incident', '', 'low', ?, ?, 'obs-tenant-1', ?, ?)").run(now, now, now, now);
			expect(() => db.prepare("INSERT INTO monitoring_incident_history (id, organization_id, incident_id, actor_user_id, action, created_at) VALUES ('bad-history', 'o2', 'inc-tenant-1', 'u3', 'opened', ?)").run(now)).toThrow(/tenant_mismatch/);
			db.prepare("INSERT INTO ai_assets (id, organization_id, fingerprint, name, asset_kind, first_seen_at, last_seen_at, created_by, created_at, updated_at) VALUES ('ai-tenant-1', 'o1', 'fp-tenant-1', 'Tenant AI', 'ai_agent', ?, ?, 'u1', ?, ?)").run(now, now, now, now);
			expect(() => db.prepare("INSERT INTO ai_traces (id, organization_id, trace_ref, asset_id, started_at, created_at) VALUES ('bad-trace', 'o2', 'trace-cross-org', 'ai-tenant-1', ?, ?)").run(now, now)).toThrow(/tenant_mismatch/);
			expect(() => db.prepare("INSERT INTO ai_incidents (id, organization_id, dedupe_key, title, category, severity, asset_id, first_seen_at, last_seen_at, created_at, updated_at) VALUES ('bad-ai-incident', 'o2', 'cross-org', 'Bad', 'other', 'low', 'ai-tenant-1', ?, ?, ?, ?)").run(now, now, now, now)).toThrow(/tenant_mismatch/);
			expect(integrity(db)).toBe("ok");
			expect(foreignKeyViolations(db)).toEqual([]);
		} finally {
			db.close();
		}
	});
});


describe("migration 0014 session SSO provenance", () => {
	it("records only OIDC or SAML evidence and removes it with its session or organization", () => {
		const db = createDatabase(ALL_MIGRATIONS.slice(0, 13));
		try {
			seedRealisticData(db);
			db.exec(MIGRATION_0014);
			const now = 1_800_000_000;
			const oidcIssuer = "https://idp.example.test";
			const samlIssuer = "saml:o1:https://idp.example.test";
			db.prepare(
				"INSERT INTO sso_identities (id, user_id, organization_id, issuer, subject, email, created_at, last_login_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
			).run("si-oidc", "u1", "o1", oidcIssuer, "owner-subject", "owner@example.test", now, now);
			db.prepare(
				"INSERT INTO sso_identities (id, user_id, organization_id, issuer, subject, email, created_at, last_login_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
			).run("si-saml", "u2", "o1", samlIssuer, "analyst-subject", "analyst@example.test", now, now);
			db.prepare(
				"INSERT INTO session_auth_methods (session_id, organization_id, protocol, issuer, authenticated_at) VALUES (?, ?, ?, ?, ?)"
			).run("s1", "o1", "oidc", oidcIssuer, now);
			expect(db.prepare("SELECT session_id, organization_id, protocol, issuer FROM session_auth_methods WHERE session_id = ?").get("s1")).toEqual({
				session_id: "s1",
				organization_id: "o1",
				protocol: "oidc",
				issuer: oidcIssuer
			});
			expect(() => db.prepare(
				"INSERT INTO session_auth_methods (session_id, organization_id, protocol, issuer, authenticated_at) VALUES (?, ?, ?, ?, ?)"
			).run("s2", "o1", "password", samlIssuer, now)).toThrow();
			expect(() => db.prepare(
				"INSERT INTO session_auth_methods (session_id, organization_id, protocol, issuer, authenticated_at) VALUES (?, ?, ?, ?, ?)"
			).run("s2", "o1", "oidc", samlIssuer, now)).toThrow();
			expect(() => db.prepare(
				"INSERT INTO session_auth_methods (session_id, organization_id, protocol, issuer, authenticated_at) VALUES (?, ?, ?, ?, ?)"
			).run("s2", "o2", "saml", samlIssuer, now)).toThrow(/session_auth_method_tenant_mismatch/);
			expect(() => db.prepare("UPDATE session_auth_methods SET issuer = ? WHERE session_id = ?").run("https://evil.example.test", "s1")).toThrow(/append.only/);
			db.prepare("DELETE FROM sessions WHERE id = ?").run("s1");
			expect(db.prepare("SELECT COUNT(*) AS count FROM session_auth_methods WHERE session_id = ?").get("s1")).toEqual({ count: 0 });
			db.prepare(
				"INSERT INTO session_auth_methods (session_id, organization_id, protocol, issuer, authenticated_at) VALUES (?, ?, ?, ?, ?)"
			).run("s2", "o1", "saml", samlIssuer, now);
			db.prepare("DELETE FROM organizations WHERE id = ?").run("o1");
			expect(db.prepare("SELECT COUNT(*) AS count FROM session_auth_methods WHERE organization_id = ?").get("o1")).toEqual({ count: 0 });
			expect(integrity(db)).toBe("ok");
			expect(foreignKeyViolations(db)).toEqual([]);
		} finally {
			db.close();
		}
	});
});
