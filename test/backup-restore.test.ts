import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import { backupLocalDatabase, createLocalDatabase, inspectSqliteDatabase, restoreLocalDatabase, signBackupManifest } from "../scripts/lib/backup.mjs";

// Synthetic test-only key. Never use this value for a real backup.
const TEST_BACKUP_HMAC_KEY = "test-only-backup-hmac-key-not-for-production-2026";
const temporaryDirectories: string[] = [];

function tempDirectory() {
	const directory = mkdtempSync(join(tmpdir(), "agentguard-backup-test-"));
	temporaryDirectories.push(directory);
	return directory;
}

afterEach(() => {
	for (const directory of temporaryDirectories.splice(0)) rmSync(directory, { recursive: true, force: true });
});

function seedLocalDatabase(path: string) {
	const db = new DatabaseSync(path);
	try {
		const now = 1_800_000_000;
		db.prepare("INSERT INTO users (id, email, display_name, password_hash, created_at) VALUES (?, ?, ?, ?, ?)")
			.run("user-1", "backup@example.test", "Backup User", "pbkdf2-sha256$210000$salt$hash", now);
		db.prepare("INSERT INTO organizations (id, name, created_at, assessment_retention_days, chat_retention_days) VALUES (?, ?, ?, ?, ?)")
			.run("org-1", "Backup Org", now, 180, 21);
		db.prepare("INSERT INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)")
			.run("org-1", "user-1", "owner", now);
		db.prepare("INSERT INTO assessments (id, organization_id, created_by, outcome, severity, findings_json, rule_version, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
			.run("assessment-1", "org-1", "user-1", "no_configuration_risks_detected", "low", '{"checks":[]}', "1.0", now);
		db.prepare("INSERT INTO audit_logs (id, organization_id, actor_user_id, event_type, metadata_json, created_at) VALUES (?, ?, ?, ?, ?, ?)")
			.run("audit-1", "org-1", "user-1", "organization.created", "{}", now);
		db.prepare("INSERT INTO chat_conversations (id, organization_id, user_id, title, created_at, updated_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
			.run("chat-1", "org-1", "user-1", "Backup chat", now, now, now + 3600);
		db.prepare("INSERT INTO chat_messages (id, conversation_id, organization_id, user_id, role, content, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
			.run("message-1", "chat-1", "org-1", "user-1", "user", "Hello", now);
	} finally {
		db.close();
	}
}

function createSeededDatabase(directory: string, name = "source.sqlite") {
	const path = createLocalDatabase(join(directory, name));
	seedLocalDatabase(path);
	return path;
}

function createVersionDatabase(directory: string, name: string, maxVersion: number) {
	const migrationsDirectory = join(directory, `migrations-v${maxVersion}`);
	mkdirSync(migrationsDirectory, { recursive: true });
	const pattern = new RegExp(`^000[1-${maxVersion}]_.*\\.sql$`);
	for (const file of readdirSync(join(process.cwd(), "migrations"))) {
		if (pattern.test(file)) {
			copyFileSync(join(process.cwd(), "migrations", file), join(migrationsDirectory, file));
		}
	}
	const path = createLocalDatabase(join(directory, name), migrationsDirectory);
	seedLocalDatabase(path);
	return path;
}

function createV6Database(directory: string, name = "source-v6.sqlite") {
	return createVersionDatabase(directory, name, 6);
}

function createV7Database(directory: string, name = "source-v7.sqlite") {
	return createVersionDatabase(directory, name, 7);
}

function rewriteManifest(result: { manifestPath: string }, mutator: (manifest: Record<string, unknown>) => void) {
	const manifest = JSON.parse(readFileSync(result.manifestPath, "utf8")) as Record<string, unknown>;
	mutator(manifest);
	manifest.hmac = signBackupManifest(manifest as never, TEST_BACKUP_HMAC_KEY);
	writeFileSync(result.manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
	return manifest;
}

describe("local backup and restore automation", () => {
	it("creates a verified backup manifest and restores all records into a new database", () => {
		const directory = tempDirectory();
		const sourcePath = createSeededDatabase(directory);
		const result = backupLocalDatabase({
			sourcePath,
			outputDirectory: join(directory, "backups"),
			now: new Date("2026-01-02T03:04:05Z"),
			hmacKey: TEST_BACKUP_HMAC_KEY
		});
		expect(existsSync(result.backupPath)).toBe(true);
		expect(result.backupPath.endsWith("agentguard-local-20260102T030405Z.sqlite")).toBe(true);
		expect(result.integrity).toBe("ok");
		expect(result.manifest.format).toBe("agentguard-local-backup-v2");
		expect(result.manifest.hmacAlgorithm).toBe("HMAC-SHA256");
		expect(result.manifest.hmac).toMatch(/^[0-9a-f]{64}$/);
		expect(result.manifest.integrity).toBe("ok");
		expect(result.manifest.foreignKeyViolations).toBe(0);
		expect(result.manifest.schemaVersion).toBe(10);
		expect(result.manifest.sha256).toMatch(/^[0-9a-f]{64}$/);
		expect(result.manifest.rowCounts.users).toBe(1);
		expect(result.manifest.rowCounts.audit_logs).toBe(1);
		expect(result.manifest.rowCounts.chat_messages).toBe(1);
		expect(result.manifest.tables).toEqual(expect.arrayContaining(["api_keys", "user_mfa", "monitoring_assets", "monitoring_observations", "monitoring_incidents", "organization_contracts", "organization_usage_events", "organization_saml_configs", "saml_cache", "scim_groups", "scim_group_members", "scim_group_role_mappings", "billing_webhook_events", "ai_assets", "ai_inspections", "ai_incidents", "ai_gateway_config", "ai_enforcement_approvals", "session_auth_methods"]));
		expect(statSync(result.backupPath).mode & 0o777).toBe(0o600);
		expect(statSync(result.manifestPath).mode & 0o777).toBe(0o600);
		const manifestFromDisk = JSON.parse(readFileSync(result.manifestPath, "utf8"));
		expect(manifestFromDisk).toEqual(result.manifest);
		expect(inspectSqliteDatabase(result.backupPath).integrity).toBe("ok");

		const targetPath = join(directory, "restored", "restored.sqlite");
		const restored = restoreLocalDatabase({
			backupPath: result.backupPath,
			manifestPath: result.manifestPath,
			targetPath,
			hmacKey: TEST_BACKUP_HMAC_KEY
		});
		expect(restored.restoredTo).toBe(targetPath);
		expect(restored.integrity).toBe("ok");
		expect(restored.hmacVerified).toBe(true);
		expect(restored.schemaVersion).toBe(10);
		expect(statSync(targetPath).mode & 0o777).toBe(0o600);
		expect(restored.rowCounts).toEqual(result.manifest.rowCounts);
		const db = new DatabaseSync(targetPath, { readOnly: true });
		try {
			expect(db.prepare("SELECT email FROM users WHERE id = 'user-1'").get()).toEqual({ email: "backup@example.test" });
			expect(db.prepare("SELECT name, chat_retention_days FROM organizations WHERE id = 'org-1'").get()).toEqual({ name: "Backup Org", chat_retention_days: 21 });
			expect(db.prepare("SELECT event_type FROM audit_logs WHERE id = 'audit-1'").get()).toEqual({ event_type: "organization.created" });
			expect(db.prepare("SELECT content FROM chat_messages WHERE id = 'message-1'").get()).toEqual({ content: "Hello" });
			expect(db.prepare("PRAGMA integrity_check").get()).toEqual({ integrity_check: "ok" });
		} finally {
			db.close();
		}
		const restoredWritable = new DatabaseSync(targetPath);
		try {
			expect(() => restoredWritable.prepare("DELETE FROM audit_logs WHERE id = 'audit-1'").run()).toThrow(/append-only/);
		} finally {
			restoredWritable.close();
		}
	});

	it("rejects tampered backups, manifests, and integrity failures", () => {
		const directory = tempDirectory();
		const sourcePath = createSeededDatabase(directory);
		const result = backupLocalDatabase({ sourcePath, outputDirectory: join(directory, "backups"), hmacKey: TEST_BACKUP_HMAC_KEY });
		const targetPath = join(directory, "restore-target.sqlite");
		const restore = (overrides: Partial<Parameters<typeof restoreLocalDatabase>[0]> = {}) => restoreLocalDatabase({
			backupPath: result.backupPath,
			manifestPath: result.manifestPath,
			targetPath,
			hmacKey: TEST_BACKUP_HMAC_KEY,
			...overrides
		});

		const tamperedBackup = join(directory, "tampered.sqlite");
		copyFileSync(result.backupPath, tamperedBackup);
		const bytes = readFileSync(tamperedBackup);
		bytes[200] ^= 0xff;
		writeFileSync(tamperedBackup, bytes);
		expect(() => restore({ backupPath: tamperedBackup })).toThrow(/checksum/);
		expect(existsSync(targetPath)).toBe(false);

		const appendedBackup = join(directory, "appended.sqlite");
		copyFileSync(result.backupPath, appendedBackup);
		writeFileSync(appendedBackup, Buffer.concat([readFileSync(appendedBackup), Buffer.from([0])]));
		expect(() => restore({ backupPath: appendedBackup })).toThrow(/size/);

		const tamperedManifestPath = join(directory, "tampered.manifest.json");
		const tamperedManifest = JSON.parse(readFileSync(result.manifestPath, "utf8"));
		tamperedManifest.sha256 = "0".repeat(64);
		writeFileSync(tamperedManifestPath, JSON.stringify(tamperedManifest));
		expect(() => restore({ manifestPath: tamperedManifestPath })).toThrow(/HMAC/);

		expect(() => restore({ hmacKey: "wrong-test-hmac-key-that-is-at-least-32-characters" })).toThrow(/HMAC/);
		expect(() => restore({ hmacKey: undefined })).toThrow(/HMAC key/);

		writeFileSync(targetPath, "existing file");
		expect(() => restore()).toThrow(/already exists/);
		const forced = restore({ force: true });
		expect(forced.integrity).toBe("ok");
		expect(forced.hmacVerified).toBe(true);
		expect(inspectSqliteDatabase(targetPath).integrity).toBe("ok");

		const garbagePath = join(directory, "garbage.sqlite");
		writeFileSync(garbagePath, "not a sqlite database");
		expect(() => backupLocalDatabase({ sourcePath: garbagePath, outputDirectory: join(directory, "garbage-backups"), hmacKey: TEST_BACKUP_HMAC_KEY })).toThrow(/Not a SQLite/);
		expect(() => backupLocalDatabase({ sourcePath: "https://example.test/remote.sqlite", outputDirectory: join(directory, "remote"), hmacKey: TEST_BACKUP_HMAC_KEY })).toThrow(/local SQLite file path/);
	});

	it("runs backup and restore through the command-line scripts", () => {
		const directory = tempDirectory();
		const sourcePath = createSeededDatabase(directory);
		const outputDirectory = join(directory, "cli-backups");
		const childEnv = { ...process.env, BACKUP_HMAC_KEY: TEST_BACKUP_HMAC_KEY };
		const backupStdout = execFileSync(process.execPath, [
			"scripts/backup-local.mjs",
			"--source", sourcePath,
			"--output", outputDirectory,
			"--label", "cli-test"
		], { cwd: process.cwd(), encoding: "utf8", env: childEnv });
		const backupResult = JSON.parse(backupStdout) as {
			backupPath: string; manifestPath: string; integrity: string; rowCounts: Record<string, number>;
		};
		expect(backupResult.integrity).toBe("ok");
		expect(backupResult.rowCounts.users).toBe(1);
		expect(existsSync(backupResult.backupPath)).toBe(true);
		expect(existsSync(backupResult.manifestPath)).toBe(true);

		const targetPath = join(directory, "cli-restored.sqlite");
		const restoreStdout = execFileSync(process.execPath, [
			"scripts/restore-local.mjs",
			"--backup", backupResult.backupPath,
			"--manifest", backupResult.manifestPath,
			"--target", targetPath
		], { cwd: process.cwd(), encoding: "utf8", env: childEnv });
		const restoreResult = JSON.parse(restoreStdout) as { restoredTo: string; integrity: string; rowCounts: Record<string, number> };
		expect(restoreResult.restoredTo).toBe(targetPath);
		expect(restoreResult.integrity).toBe("ok");
		expect(restoreResult.rowCounts).toEqual(backupResult.rowCounts);
	});

	it("restores a genuine schema v6 backup without billing_webhook_events", () => {
		const directory = tempDirectory();
		const sourcePath = createV6Database(directory);
		const result = backupLocalDatabase({
			sourcePath,
			outputDirectory: join(directory, "backups"),
			hmacKey: TEST_BACKUP_HMAC_KEY
		});
		expect(result.manifest.schemaVersion).toBe(6);
		expect(result.manifest.tables).not.toContain("billing_webhook_events");
		const targetPath = join(directory, "restored-v6.sqlite");
		const restored = restoreLocalDatabase({
			backupPath: result.backupPath,
			manifestPath: result.manifestPath,
			targetPath,
			hmacKey: TEST_BACKUP_HMAC_KEY
		});
		expect(restored.schemaVersion).toBe(6);
		expect(restored.tables).not.toContain("billing_webhook_events");
		expect(inspectSqliteDatabase(targetPath).tables).not.toContain("billing_webhook_events");
	});

	it("restores a legacy schema v6 manifest for a v7 backup that contains billing_webhook_events", () => {
		const directory = tempDirectory();
		const sourcePath = createV7Database(directory);
		const result = backupLocalDatabase({
			sourcePath,
			outputDirectory: join(directory, "backups"),
			hmacKey: TEST_BACKUP_HMAC_KEY
		});
		expect(result.manifest.schemaVersion).toBe(7);
		rewriteManifest(result, manifest => {
			manifest.schemaVersion = 6;
		});
		const targetPath = join(directory, "restored-legacy-v6.sqlite");
		const restored = restoreLocalDatabase({
			backupPath: result.backupPath,
			manifestPath: result.manifestPath,
			targetPath,
			hmacKey: TEST_BACKUP_HMAC_KEY
		});
		expect(restored.schemaVersion).toBe(7);
		expect(restored.tables).toContain("billing_webhook_events");
		expect(restored.tables).not.toContain("scim_group_role_mappings");
		expect(inspectSqliteDatabase(targetPath).tables).toContain("billing_webhook_events");
	});

	it("restores a current schema v10 backup", () => {
		const directory = tempDirectory();
		const sourcePath = createSeededDatabase(directory);
		const result = backupLocalDatabase({
			sourcePath,
			outputDirectory: join(directory, "backups"),
			hmacKey: TEST_BACKUP_HMAC_KEY
		});
		const targetPath = join(directory, "restored-v10.sqlite");
		const restored = restoreLocalDatabase({
			backupPath: result.backupPath,
			manifestPath: result.manifestPath,
			targetPath,
			hmacKey: TEST_BACKUP_HMAC_KEY
		});
		expect(restored.schemaVersion).toBe(10);
		expect(restored.tables).toContain("billing_webhook_events");
		expect(restored.tables).toContain("scim_group_role_mappings");
		expect(restored.tables).toContain("ai_assets");
		expect(restored.tables).toContain("ai_enforcement_approvals");
		expect(restored.tables).toContain("session_auth_methods");
	});

	it("rejects backups with unknown tables", () => {
		const directory = tempDirectory();
		const sourcePath = createSeededDatabase(directory);
		const result = backupLocalDatabase({
			sourcePath,
			outputDirectory: join(directory, "backups"),
			hmacKey: TEST_BACKUP_HMAC_KEY
		});
		rewriteManifest(result, manifest => {
			(manifest.tables as string[]).push("unexpected_table");
		});
		const targetPath = join(directory, "restore-unknown.sqlite");
		expect(() => restoreLocalDatabase({
			backupPath: result.backupPath,
			manifestPath: result.manifestPath,
			targetPath,
			hmacKey: TEST_BACKUP_HMAC_KEY
		})).toThrow(/unrecognized/i);
		expect(existsSync(targetPath)).toBe(false);
	});

	it("rejects backups with missing required tables", () => {
		const directory = tempDirectory();
		const sourcePath = createSeededDatabase(directory);
		const result = backupLocalDatabase({
			sourcePath,
			outputDirectory: join(directory, "backups"),
			hmacKey: TEST_BACKUP_HMAC_KEY
		});
		rewriteManifest(result, manifest => {
			manifest.tables = (manifest.tables as string[]).filter(table => table !== "billing_webhook_events");
			manifest.schemaVersion = 10;
		});
		const targetPath = join(directory, "restore-missing.sqlite");
		expect(() => restoreLocalDatabase({
			backupPath: result.backupPath,
			manifestPath: result.manifestPath,
			targetPath,
			hmacKey: TEST_BACKUP_HMAC_KEY
		})).toThrow(/missing required table/i);
		expect(existsSync(targetPath)).toBe(false);
	});

	it("rejects manifest and schema version mismatches", () => {
		const directory = tempDirectory();
		const sourcePath = createSeededDatabase(directory);
		const result = backupLocalDatabase({
			sourcePath,
			outputDirectory: join(directory, "backups"),
			hmacKey: TEST_BACKUP_HMAC_KEY
		});
		rewriteManifest(result, manifest => {
			manifest.schemaVersion = 5;
		});
		const targetPath = join(directory, "restore-mismatch.sqlite");
		expect(() => restoreLocalDatabase({
			backupPath: result.backupPath,
			manifestPath: result.manifestPath,
			targetPath,
			hmacKey: TEST_BACKUP_HMAC_KEY
		})).toThrow(/incompatible table|schema version/i);
		expect(existsSync(targetPath)).toBe(false);
	});

	it("rejects tampered legacy v6 manifests", () => {
		const directory = tempDirectory();
		const sourcePath = createV7Database(directory);
		const result = backupLocalDatabase({
			sourcePath,
			outputDirectory: join(directory, "backups"),
			hmacKey: TEST_BACKUP_HMAC_KEY
		});
		rewriteManifest(result, manifest => {
			manifest.schemaVersion = 6;
		});
		const tamperedManifestPath = join(directory, "tampered-legacy.manifest.json");
		const tamperedManifest = JSON.parse(readFileSync(result.manifestPath, "utf8")) as Record<string, unknown>;
		tamperedManifest.schemaVersion = 7;
		writeFileSync(tamperedManifestPath, JSON.stringify(tamperedManifest));
		const targetPath = join(directory, "restore-tampered-legacy.sqlite");
		expect(() => restoreLocalDatabase({
			backupPath: result.backupPath,
			manifestPath: tamperedManifestPath,
			targetPath,
			hmacKey: TEST_BACKUP_HMAC_KEY
		})).toThrow(/HMAC/i);
		expect(existsSync(targetPath)).toBe(false);
	});
});
