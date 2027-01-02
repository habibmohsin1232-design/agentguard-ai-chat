import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import { checkCloudflareAccess, checkMigrationFiles, checkScheduledTasks, parseEnvFile, parseJsonc, runStagingReadiness } from "../scripts/lib/staging-readiness.mjs";

const temporaryDirectories: string[] = [];

function tempDirectory() {
	const directory = mkdtempSync(join(tmpdir(), "agentguard-readiness-test-"));
	temporaryDirectories.push(directory);
	return directory;
}

afterEach(() => {
	for (const directory of temporaryDirectories.splice(0)) rmSync(directory, { recursive: true, force: true });

});

function blockerCodes(report: { blockers: Array<{ check: string; code: string }> }) {
	return report.blockers.map(blocker => `${blocker.check}:${blocker.code}`);
}

function validConfigFile(directory: string) {
	const path = join(directory, "wrangler.staging.jsonc");
	writeFileSync(path, `{
		// Synthetic test-only configuration. Do not use these values for a real deployment.
		"name": "agentguard-staging",
		"main": "src/index.ts",
		"compatibility_date": "2025-10-08",
		"d1_databases": [
			{
				"binding": "DB",
				"database_name": "agentguard-staging-db",
				"database_id": "${randomUUID()}",
				"migrations_dir": "migrations",
			},
		],
		"ai": { "binding": "AI" },
		"vars": { "APP_ORIGIN": "https://staging.agentguard.test" },
		"triggers": { "crons": ["* * * * *"] },
	}`);
	return path;
}

function validEnv() {
	return {
		APP_ORIGIN: "https://staging.agentguard.test",
		PUBLIC_APP_URL: "https://staging.agentguard.test",
		EMAIL_FROM: "security@agentguard.test",
		EMAIL_API_KEY: "re_live_secret_value_12345",
		SECURITY_ALERT_WEBHOOK_URL: "https://alerts.agentguard.test/hook",
		// Synthetic test-only keys. These are not real credentials.
		CREDENTIAL_ENCRYPTION_KEY: "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY",
		AUDIT_ARCHIVE_HMAC_KEY: "test-only-audit-archive-hmac-key-not-for-production-2026",
		CF_ACCESS_REQUIRED: "true",
		CF_ACCESS_TEAM_DOMAIN: "https://synthetic.cloudflareaccess.com",
		CF_ACCESS_AUD: "synthetic-access-audience"
	};
}

describe("staging readiness configuration checks", () => {
	it("parses JSONC comments, trailing commas, and env files safely", () => {
		const parsed = parseJsonc(`{
			// comment
			"url": "https://example.test/path", /* block */
			"list": [1, 2,],
		}`);
		expect(parsed).toEqual({ url: "https://example.test/path", list: [1, 2] });
		expect(parseEnvFile(`# comment\nAPP_ORIGIN="https://staging.agentguard.test"\nEMAIL_API_KEY='secret-value'\nIGNORED LINE\n`)).toEqual({
			APP_ORIGIN: "https://staging.agentguard.test",
			EMAIL_API_KEY: "secret-value"
		});
	});

	it("reports blockers for the current repository production configuration without leaking identifiers or secrets", () => {
		const report = runStagingReadiness({ rootDir: process.cwd(), env: {} });
		expect(report.ready).toBe(false);
		const codes = blockerCodes(report);
		expect(codes).toContain("d1:D1_BINDING_MISSING");
		expect(codes).toContain("email:APP_ORIGIN_MISSING");
		expect(codes).toContain("email:EMAIL_FROM_MISSING");
		expect(codes).toContain("email:EMAIL_API_KEY_MISSING");
		const checks = Object.fromEntries(report.checks.map(check => [check.id, check]));
		expect(checks.workers_ai.status).toBe("pass");
		expect(checks.cookies.status).toBe("pass");
		expect(checks.migrations.status).toBe("pass");
		const serialized = JSON.stringify(report);
		expect(serialized).not.toContain("eec094b8-5a51-414d-99a3-7c1a570efaf1");
		expect(serialized).not.toContain("agentguard-preview-db");
		expect(serialized).toContain("remote_verification");
	});

	it("passes with complete synthetic staging configuration and never prints secret values", () => {
		const directory = tempDirectory();
		const configPath = validConfigFile(directory);
		const env = validEnv();
		const report = runStagingReadiness({ rootDir: process.cwd(), configPath, env });
		expect(report.ready).toBe(true);
		expect(report.blockers).toEqual([]);
		const checks = Object.fromEntries(report.checks.map(check => [check.id, check]));
		expect(checks.d1.status).toBe("pass");
		expect(checks.d1.details.database_id_format).toBe("valid_not_verified");
		expect(checks.workers_ai.status).toBe("pass");
		expect(checks.cookies.status).toBe("pass");
		expect(checks.email.status).toBe("pass");
		expect(checks.cloudflare_access.status).toBe("pass");
		expect(checks.scheduled_tasks.status).toBe("pass");
		expect(checks.migrations.status).toBe("pass");
		expect(checks.migrations.details.files).toEqual([
			"0001_platform.sql",
			"0002_governance.sql",
			"0003_operations.sql",
			"0004_enterprise.sql",
			"0005_monitoring.sql",
			"0006_enterprise_identity_contracts.sql",
			"0007_admin_chat_audit_billing.sql",
			"0008_organization_mfa_enforcement.sql",
			"0009_scim_group_role_mappings.sql",
				"0010_scim_manual_role_overrides.sql",
				"0011_ai_security.sql",
			"0012_tenant_integrity_and_siem_leases.sql",
			"0013_combined_asset_entitlements.sql",
			"0014_session_sso_provenance.sql"
		]);
		const serialized = JSON.stringify(report);
		for (const secret of [
			"re_live_secret_value_12345",
			"https://alerts.agentguard.test/hook",
			"security@agentguard.test",
			"staging.agentguard.test",
			"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY",
			"test-only-audit-archive-hmac-key-not-for-production-2026"
		]) {
			expect(serialized).not.toContain(secret);
		}
		expect(serialized).not.toMatch(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i);
	});

	it("rejects placeholder, insecure, or mismatched email and origin values", () => {
		const directory = tempDirectory();
		const configPath = validConfigFile(directory);
		const cases: Array<[Record<string, string>, string]> = [
			[{ ...validEnv(), APP_ORIGIN: "http://staging.agentguard.test" }, "email:APP_ORIGIN_INVALID"],
			[{ ...validEnv(), PUBLIC_APP_URL: "https://other.agentguard.test" }, "email:PUBLIC_APP_URL_MISMATCH"],
			[{ ...validEnv(), EMAIL_FROM: "change-me" }, "email:EMAIL_FROM_INVALID"],
			[{ ...validEnv(), EMAIL_API_KEY: "your-api-key" }, "email:EMAIL_API_KEY_INVALID"],
			[{ ...validEnv(), EMAIL_API_KEY: "" }, "email:EMAIL_API_KEY_MISSING"]
		];
		for (const [env, expected] of cases) {
			const report = runStagingReadiness({ rootDir: process.cwd(), configPath, env });
			expect(report.ready).toBe(false);
			expect(blockerCodes(report)).toContain(expected);
		}
	});

	it("detects invalid D1 settings and incomplete migration sequences", () => {
		const directory = tempDirectory();
		const configPath = join(directory, "wrangler.bad.jsonc");
		writeFileSync(configPath, JSON.stringify({
			ai: {},
			d1_databases: [{ binding: "DB", database_name: "placeholder", database_id: "not-a-uuid" }]
		}));
		const report = runStagingReadiness({ rootDir: process.cwd(), configPath, env: validEnv() });
		const codes = blockerCodes(report);
		expect(codes).toContain("d1:D1_DATABASE_NAME_INVALID");
		expect(codes).toContain("d1:D1_DATABASE_ID_INVALID");
		expect(codes).toContain("workers_ai:AI_BINDING_MISSING");

		const migrationsDirectory = join(directory, "migrations");
		mkdirSync(migrationsDirectory);
		writeFileSync(join(migrationsDirectory, "0001_platform.sql"), "-- base");
		writeFileSync(join(migrationsDirectory, "0003_operations.sql"), "-- gap");
		const migrationCheck = checkMigrationFiles({ migrationsDirectory, config: {} });
		expect(migrationCheck.status).toBe("blocker");
		expect(migrationCheck.blockers).toContain("MIGRATION_SEQUENCE_GAP");

		const localDbPath = join(directory, "local.sqlite");
		const db = new DatabaseSync(localDbPath);
		try {
			db.exec("CREATE TABLE d1_migrations (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT)");
			db.prepare("INSERT INTO d1_migrations (name) VALUES (?)").run("0001_platform.sql");
			db.prepare("INSERT INTO d1_migrations (name) VALUES (?)").run("0002_governance.sql");
		} finally {
			db.close();
		}
		const pendingCheck = checkMigrationFiles({ migrationsDirectory: join(process.cwd(), "migrations"), config: {}, localDbPath });
		expect(pendingCheck.blockers).toContain("LOCAL_MIGRATIONS_PENDING");
		expect(pendingCheck.details.local_missing).toEqual(["0003_operations.sql", "0004_enterprise.sql", "0005_monitoring.sql", "0006_enterprise_identity_contracts.sql", "0007_admin_chat_audit_billing.sql", "0008_organization_mfa_enforcement.sql", "0009_scim_group_role_mappings.sql", "0010_scim_manual_role_overrides.sql", "0011_ai_security.sql", "0012_tenant_integrity_and_siem_leases.sql", "0013_combined_asset_entitlements.sql",
			"0014_session_sso_provenance.sql"]);
		const appliedDb = new DatabaseSync(localDbPath);
		try {
			for (const name of ["0003_operations.sql", "0004_enterprise.sql", "0005_monitoring.sql", "0006_enterprise_identity_contracts.sql", "0007_admin_chat_audit_billing.sql", "0008_organization_mfa_enforcement.sql", "0009_scim_group_role_mappings.sql", "0010_scim_manual_role_overrides.sql", "0011_ai_security.sql", "0012_tenant_integrity_and_siem_leases.sql", "0013_combined_asset_entitlements.sql",
			"0014_session_sso_provenance.sql"]) {
				appliedDb.prepare("INSERT INTO d1_migrations (name) VALUES (?)").run(name);
			}
		} finally {
			appliedDb.close();
		}
		const completeCheck = checkMigrationFiles({ migrationsDirectory: join(process.cwd(), "migrations"), config: {}, localDbPath });
		expect(completeCheck.blockers).toEqual([]);
		expect(completeCheck.details.local_applied).toBe("complete");
	});

	it("runs through the CLI and exits nonzero on blockers without printing secrets", () => {
		const directory = tempDirectory();
		const configPath = validConfigFile(directory);
		const envPath = join(directory, "staging.env");
		writeFileSync(envPath, [
			"# staging values",
			"APP_ORIGIN=\"https://staging.agentguard.test\"",
			"PUBLIC_APP_URL=\"https://staging.agentguard.test\"",
			"EMAIL_FROM=\"security@agentguard.test\"",
			"EMAIL_API_KEY=\"re_live_secret_value_12345\"",
			"SECURITY_ALERT_WEBHOOK_URL=\"https://alerts.agentguard.test/hook\"",
			"CREDENTIAL_ENCRYPTION_KEY=\"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY\"",
			"AUDIT_ARCHIVE_HMAC_KEY=\"test-only-audit-archive-hmac-key-not-for-production-2026\""
		].join("\n"));

		const passing = spawnSync(process.execPath, [
			"scripts/staging-readiness.mjs",
			"--config", configPath,
			"--env-file", envPath,
			"--json"
		], { cwd: process.cwd(), encoding: "utf8", env: { PATH: process.env.PATH ?? "" } });
		expect(passing.status).toBe(0);
		const passingReport = JSON.parse(passing.stdout) as { ready: boolean; blockers: unknown[] };
		expect(passingReport.ready).toBe(true);
		expect(passingReport.blockers).toEqual([]);
		expect(passing.stdout).not.toContain("re_live_secret_value_12345");
		expect(passing.stdout).not.toContain("security@agentguard.test");
		expect(passing.stdout).not.toContain("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY");
		expect(passing.stdout).not.toContain("test-only-audit-archive-hmac-key-not-for-production-2026");

		const failing = spawnSync(process.execPath, [
			"scripts/staging-readiness.mjs",
			"--config", join(process.cwd(), "wrangler.jsonc"),
			"--json"
		], { cwd: process.cwd(), encoding: "utf8", env: { PATH: process.env.PATH ?? "" } });
		expect(failing.status).toBe(1);
		const failingReport = JSON.parse(failing.stdout) as { ready: boolean; blockers: Array<{ check: string; code: string }> };
		expect(failingReport.ready).toBe(false);
		expect(blockerCodes(failingReport)).toContain("d1:D1_BINDING_MISSING");
	});
	it("fails closed in readiness when Cloudflare Access is only partially configured or malformed", () => {
		const source = readFileSync(join(process.cwd(), "src/index.ts"), "utf8");
		const partial = checkCloudflareAccess({
			env: { CF_ACCESS_REQUIRED: "true", CF_ACCESS_TEAM_DOMAIN: "https://synthetic.cloudflareaccess.com" },
			indexSource: source
		});
		expect(partial.blockers).toContain("CF_ACCESS_AUD_MISSING");
		const malformed = checkCloudflareAccess({
			env: {
				CF_ACCESS_REQUIRED: "true",
				CF_ACCESS_TEAM_DOMAIN: "http://synthetic.cloudflareaccess.com",
				CF_ACCESS_AUD: "synthetic-audience"
			},
			indexSource: source
		});
		expect(malformed.blockers).toContain("CF_ACCESS_TEAM_DOMAIN_INVALID");
		const invalidSetting = checkCloudflareAccess({
			env: { CF_ACCESS_REQUIRED: "sometimes" },
			indexSource: source
		});
		expect(invalidSetting.blockers).toContain("CF_ACCESS_REQUIRED_INVALID");
		expect(JSON.stringify(partial)).not.toContain("synthetic.cloudflareaccess.com");
		expect(JSON.stringify(partial)).not.toContain("synthetic-audience");
	});

	it("blocks a deployment config that omits the minute cron needed for outbox delivery", () => {
		const directory = tempDirectory();
		const configPath = validConfigFile(directory);
		const config = parseJsonc(readFileSync(configPath, "utf8")) as Record<string, unknown>;
		delete config.triggers;
		writeFileSync(configPath, JSON.stringify(config));
		const report = runStagingReadiness({
			rootDir: process.cwd(),
			configPath,
			env: validEnv()
		});
		expect(blockerCodes(report)).toContain("scheduled_tasks:MINUTE_CRON_MISSING");
		expect(report.checks.find(check => check.id === "scheduled_tasks")?.status).toBe("blocker");
	});

	it("detects missing scheduled handlers even when the cron expression exists", () => {
		const config = { triggers: { crons: ["* * * * *"] } };
		const result = checkScheduledTasks({ config, indexSource: "export default { scheduled() {} };" });
		expect(result.blockers).toContain("SECURITY_OUTBOX_SCHEDULE_MISSING");
		expect(result.blockers).toContain("QUARTER_HOUR_MAINTENANCE_SCHEDULE_MISSING");
	});


});
