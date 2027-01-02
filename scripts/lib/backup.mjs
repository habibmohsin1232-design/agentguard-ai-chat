import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import {
	chmodSync,
	closeSync,
	copyFileSync,
	existsSync,
	fsyncSync,
	mkdirSync,
	openSync,
	readFileSync,
	readdirSync,
	renameSync,
	rmSync,
	statSync,
	writeFileSync
} from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";

export const BACKUP_FORMAT = "agentguard-local-backup-v2";
const SQLITE_HEADER = "SQLite format 3\u0000";
const HMAC_ALGORITHM = "HMAC-SHA256";
const CORE_TABLES = [
	"users",
	"organizations",
	"organization_members",
	"audit_logs",
	"sessions",
	"password_resets",
	"invitations",
	"assessments",
	"rate_limits",
	"chat_conversations",
	"chat_messages",
	"audit_archives"
];
const ENTERPRISE_TABLES = [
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
];
const MONITORING_TABLES = [
	"monitoring_assets",
	"monitoring_observations",
	"monitoring_incidents",
	"monitoring_incident_history"
];
const ENTERPRISE_IDENTITY_CONTRACT_TABLES = [
	"organization_saml_configs",
	"saml_login_states",
	"saml_cache",
	"scim_groups",
	"scim_group_members",
	"organization_contracts",
	"organization_usage_events"
];
const ADMIN_CHAT_AUDIT_BILLING_TABLES = [
	"billing_webhook_events"
];
const SCIM_GROUP_ROLE_MAPPING_TABLES = [
	"scim_group_role_mappings"
];
const AI_SECURITY_TABLES = [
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
];
const SESSION_AUTH_TABLES = [
	"session_auth_methods"
];
const REQUIRED_TABLES = [...CORE_TABLES, ...ENTERPRISE_TABLES];
const VERSION_5_TABLES = [...REQUIRED_TABLES, ...MONITORING_TABLES];
const VERSION_6_TABLES = [...VERSION_5_TABLES, ...ENTERPRISE_IDENTITY_CONTRACT_TABLES];
const VERSION_7_TABLES = [...VERSION_6_TABLES, ...ADMIN_CHAT_AUDIT_BILLING_TABLES];
const VERSION_8_TABLES = [...VERSION_7_TABLES, ...SCIM_GROUP_ROLE_MAPPING_TABLES];
const VERSION_9_TABLES = [...VERSION_8_TABLES, ...AI_SECURITY_TABLES];
const VERSION_10_TABLES = [...VERSION_9_TABLES, ...SESSION_AUTH_TABLES];
const RECOGNIZED_TABLES = new Set(VERSION_10_TABLES);

function assertLocalPath(value, label) {
	if (typeof value !== "string" || !value.trim()) throw new Error(`${label} path is required`);
	if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value.trim())) {
		throw new Error(`${label} must be a local SQLite file path; remote URLs are not supported`);
	}
	return resolve(value);
}

function sha256File(path) {
	const hash = createHash("sha256");
	hash.update(readFileSync(path));
	return hash.digest("hex");
}

function schemaVersionForTables(tables) {
	if (!Array.isArray(tables) || tables.some(table => !RECOGNIZED_TABLES.has(table))) return 0;
	if (SESSION_AUTH_TABLES.every(table => tables.includes(table))) return 10;
	if (AI_SECURITY_TABLES.every(table => tables.includes(table))) return 9;
	if (SCIM_GROUP_ROLE_MAPPING_TABLES.every(table => tables.includes(table))) return 8;
	if (ADMIN_CHAT_AUDIT_BILLING_TABLES.every(table => tables.includes(table))) return 7;
	if (ENTERPRISE_IDENTITY_CONTRACT_TABLES.every(table => tables.includes(table))) return 6;
	if (MONITORING_TABLES.every(table => tables.includes(table))) return 5;
	if (ENTERPRISE_TABLES.every(table => tables.includes(table))) return 4;
	if (tables.includes("audit_archives")) return 3;
	if (tables.includes("chat_conversations") && tables.includes("chat_messages")) return 2;
	if (tables.includes("users") && tables.includes("organizations")) return 1;
	return 0;
}

function isLegacyV6WithBillingTables(tables) {
	const unique = new Set(tables);
	return unique.size === VERSION_7_TABLES.length && VERSION_7_TABLES.every(table => unique.has(table));
}

function assertRecognizedTables(tables, label) {
	for (const table of tables) {
		if (!RECOGNIZED_TABLES.has(table)) {
			throw new Error(`${label} contains unrecognized table: ${table}`);
		}
	}
}

function allowedTablesForVersion(version) {
	if (version === 10) return VERSION_10_TABLES;
	if (version === 9) return VERSION_9_TABLES;
	if (version === 8) return VERSION_8_TABLES;
	if (version === 7) return VERSION_7_TABLES;
	if (version === 6) return VERSION_7_TABLES;
	if (version === 5) return VERSION_5_TABLES;
	if (version === 4) return REQUIRED_TABLES;
	if (version === 3) return CORE_TABLES;
	if (version === 2) return CORE_TABLES.filter(table => table !== "audit_archives");
	if (version === 1) return ["users", "organizations", "organization_members", "audit_logs", "sessions", "password_resets", "invitations", "assessments", "rate_limits"];
	return [];
}

function requiredTablesForVersion(version) {
	if (version === 10) return VERSION_10_TABLES;
	if (version === 9) return VERSION_9_TABLES;
	if (version === 8) return VERSION_8_TABLES;
	if (version === 7) return VERSION_7_TABLES;
	if (version === 6) return VERSION_6_TABLES;
	if (version === 5) return VERSION_5_TABLES;
	if (version === 4) return REQUIRED_TABLES;
	if (version === 3) return CORE_TABLES;
	if (version === 2) return CORE_TABLES.filter(table => table !== "audit_archives");
	if (version === 1) return ["users", "organizations", "organization_members", "audit_logs", "sessions", "password_resets", "invitations", "assessments", "rate_limits"];
	return [];
}

function assertSqliteFile(path) {
	if (!existsSync(path)) throw new Error(`SQLite file not found: ${basename(path)}`);
	const bytes = readFileSync(path).subarray(0, 16);
	if (bytes.toString("utf8") !== SQLITE_HEADER) {
		throw new Error(`Not a SQLite database file: ${basename(path)}`);
	}
}

function fsyncFile(path) {
	const descriptor = openSync(path, "r");
	try {
		fsyncSync(descriptor);
	} finally {
		closeSync(descriptor);
	}
}

function writeFileDurable(path, content) {
	writeFileSync(path, content, { mode: 0o600, flag: "wx" });
	chmodSync(path, 0o600);
	fsyncFile(path);
}

export function applyMigrationsToDatabase(db, migrationsDirectory = join(process.cwd(), "migrations")) {
	if (!existsSync(migrationsDirectory)) throw new Error("Migrations directory not found");
	const files = readdirSync(migrationsDirectory).filter(name => name.endsWith(".sql")).sort();
	if (!files.length) throw new Error("No migration files found");
	db.exec("PRAGMA foreign_keys = ON;");
	for (const file of files) {
		db.exec(readFileSync(join(migrationsDirectory, file), "utf8"));
	}
	return files;
}

export function createLocalDatabase(filePath, migrationsDirectory = join(process.cwd(), "migrations")) {
	const target = assertLocalPath(filePath, "Database");
	mkdirSync(dirname(target), { recursive: true, mode: 0o700 });
	const db = new DatabaseSync(target);
	try {
		applyMigrationsToDatabase(db, migrationsDirectory);
	} finally {
		db.close();
	}
	chmodSync(target, 0o600);
	return target;
}

export function inspectSqliteDatabase(filePath) {
	const target = assertLocalPath(filePath, "Database");
	assertSqliteFile(target);
	const db = new DatabaseSync(target, { readOnly: true });
	try {
		const integrityRows = db.prepare("PRAGMA integrity_check").all();
		const integrity = integrityRows.map(row => String(Object.values(row)[0])).join("; ");
		const foreignKeyRows = db.prepare("PRAGMA foreign_key_check").all();
		const tables = db.prepare(
			"SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
		).all().map(row => String(row.name));
		const rowCounts = {};
		for (const table of tables) {
			const quoted = `"${table.replaceAll("\"", "\"\"")}"`;
			rowCounts[table] = Number(db.prepare(`SELECT COUNT(*) AS count FROM ${quoted}`).get().count);
		}
		return {
			integrity: integrity === "ok" ? "ok" : integrity,
			foreignKeyViolations: foreignKeyRows.length,
			tables,
			rowCounts,
			schemaVersion: schemaVersionForTables(tables)
		};
	} finally {
		db.close();
	}
}

function backupTimestamp(date = new Date()) {
	return date.toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
}

export function resolveBackupHmacKey(options = {}) {
	let key = options.hmacKey;
	if (!key && options.hmacKeyFile) {
		try {
			key = readFileSync(assertLocalPath(options.hmacKeyFile, "HMAC key file"), "utf8").trim();
		} catch {
			throw new Error("Backup HMAC key file is unreadable");
		}
	}
	if (!key) key = process.env.BACKUP_HMAC_KEY;
	if (typeof key !== "string" || key.trim().length < 32 || key.trim().length > 4096) {
		throw new Error("A backup HMAC key of at least 32 characters is required. Set BACKUP_HMAC_KEY or pass --hmac-key-file.");
	}
	return key.trim();
}

function manifestHmacPayload(manifest) {
	return JSON.stringify({
		format: manifest.format,
		createdAt: manifest.createdAt,
		sourceFile: manifest.sourceFile,
		backupFile: manifest.backupFile,
		byteLength: manifest.byteLength,
		sha256: manifest.sha256,
		integrity: manifest.integrity,
		foreignKeyViolations: manifest.foreignKeyViolations,
		schemaVersion: manifest.schemaVersion,
		tables: manifest.tables,
		rowCounts: manifest.rowCounts,
		hmacAlgorithm: manifest.hmacAlgorithm
	});
}

export function signBackupManifest(manifest, key) {
	return createHmac("sha256", key).update(manifestHmacPayload(manifest)).digest("hex");
}

export function verifyBackupManifestHmac(manifest, key) {
	if (typeof manifest.hmac !== "string" || !/^[0-9a-f]{64}$/.test(manifest.hmac)) return false;
	const expected = Buffer.from(signBackupManifest(manifest, key), "utf8");
	const supplied = Buffer.from(manifest.hmac, "utf8");
	return expected.length === supplied.length && timingSafeEqual(expected, supplied);
}

function validateManifestShape(manifest) {
	if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) throw new Error("Backup manifest is invalid");
	if (manifest.format !== BACKUP_FORMAT) throw new Error("Unsupported backup manifest format");
	if (manifest.hmacAlgorithm !== HMAC_ALGORITHM) throw new Error("Unsupported backup manifest HMAC algorithm");
	if (!Number.isInteger(manifest.byteLength) || manifest.byteLength <= 0) throw new Error("Backup manifest byte length is invalid");
	if (typeof manifest.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(manifest.sha256)) throw new Error("Backup manifest checksum is invalid");
	if (manifest.integrity !== "ok") throw new Error("Backup manifest integrity status is invalid");
	if (manifest.foreignKeyViolations !== 0) throw new Error("Backup manifest reports foreign-key violations");
	if (!Number.isInteger(manifest.schemaVersion) || manifest.schemaVersion < 1 || manifest.schemaVersion > 10) throw new Error("Backup manifest schema version is invalid");
	if (!Array.isArray(manifest.tables) || !manifest.tables.every(table => typeof table === "string")) throw new Error("Backup manifest table list is invalid");
	if (new Set(manifest.tables).size !== manifest.tables.length) throw new Error("Backup manifest table list is invalid");
	assertRecognizedTables(manifest.tables, "Backup manifest");
	const allowedTables = new Set(allowedTablesForVersion(manifest.schemaVersion));
	for (const table of manifest.tables) {
		if (!allowedTables.has(table)) throw new Error(`Backup manifest contains incompatible table for schema version ${manifest.schemaVersion}: ${table}`);
	}
	if (!manifest.rowCounts || typeof manifest.rowCounts !== "object" || Array.isArray(manifest.rowCounts)) throw new Error("Backup manifest row counts are invalid");
	for (const [table, count] of Object.entries(manifest.rowCounts)) {
		if (typeof table !== "string" || !table || !Number.isInteger(count) || count < 0) throw new Error("Backup manifest row counts are invalid");
	}
	const required = requiredTablesForVersion(manifest.schemaVersion);
	for (const table of required) {
		if (!manifest.tables.includes(table)) throw new Error(`Backup manifest is missing required table: ${table}`);
	}
	// Legacy v6 backups may contain the v7 billing table if they were created
	// after migration 0007 by an older backup script. Accept only the exact v7
	// table set in that case; any other mismatch is rejected.
	if (manifest.schemaVersion === 6 && manifest.tables.some(table => ADMIN_CHAT_AUDIT_BILLING_TABLES.includes(table))) {
		if (!isLegacyV6WithBillingTables(manifest.tables)) {
			throw new Error("Backup manifest schema version does not match its tables");
		}
	}
}

function assertInspectionMatches(inspection, manifest) {
	if (inspection.integrity !== "ok") throw new Error("Backup database integrity check failed");
	if (inspection.foreignKeyViolations !== 0) throw new Error("Backup database foreign-key check failed");
	assertRecognizedTables(inspection.tables, "Backup database");
	const legacyV6 = manifest.schemaVersion === 6
		&& inspection.schemaVersion === 7
		&& isLegacyV6WithBillingTables(inspection.tables);
	if (inspection.schemaVersion !== manifest.schemaVersion && !legacyV6) {
		throw new Error("Backup schema version does not match the manifest");
	}
	if (JSON.stringify(inspection.tables) !== JSON.stringify([...manifest.tables].sort())) {
		throw new Error("Backup table list does not match the manifest");
	}
	if (JSON.stringify(inspection.rowCounts) !== JSON.stringify(manifest.rowCounts)) {
		throw new Error("Backup row counts do not match the manifest");
	}
}

/**
 * Creates a consistent local/test SQLite backup with mode 0600, a mode 0600
 * HMAC-signed manifest, atomic file replacement, integrity checks, and
 * foreign-key checks.
 */
export function backupLocalDatabase(options) {
	const sourcePath = assertLocalPath(options.sourcePath, "Source");
	if (!existsSync(sourcePath)) throw new Error(`Source SQLite file not found: ${basename(sourcePath)}`);
	const outputDirectory = assertLocalPath(options.outputDirectory, "Output directory");
	const hmacKey = resolveBackupHmacKey(options);
	mkdirSync(outputDirectory, { recursive: true, mode: 0o700 });
	const sourceInspect = inspectSqliteDatabase(sourcePath);
	if (sourceInspect.integrity !== "ok") throw new Error("Source database integrity check failed");
	if (sourceInspect.foreignKeyViolations !== 0) throw new Error("Source database foreign-key check failed");

	const label = typeof options.label === "string" && /^[a-z0-9_-]+$/i.test(options.label)
		? options.label
		: "agentguard-local";
	const backupFile = `${label}-${backupTimestamp(options.now ?? new Date())}.sqlite`;
	const backupPath = join(outputDirectory, backupFile);
	if (existsSync(backupPath)) throw new Error("Backup file already exists");
	const manifestPath = `${backupPath}.manifest.json`;
	if (existsSync(manifestPath)) throw new Error("Backup manifest already exists");
	const temporaryBackupPath = join(outputDirectory, `.${backupFile}.${randomUUID()}.tmp`);
	const temporaryManifestPath = join(outputDirectory, `.${backupFile}.${randomUUID()}.manifest.tmp`);

	try {
		const source = new DatabaseSync(sourcePath);
		try {
			const escaped = temporaryBackupPath.replaceAll("'", "''");
			source.exec(`VACUUM INTO '${escaped}'`);
		} finally {
			source.close();
		}
		chmodSync(temporaryBackupPath, 0o600);
		const backupInspect = inspectSqliteDatabase(temporaryBackupPath);
		if (backupInspect.integrity !== "ok") throw new Error("Backup database integrity check failed");
		if (backupInspect.foreignKeyViolations !== 0) throw new Error("Backup database foreign-key check failed");
		if (JSON.stringify(backupInspect.tables) !== JSON.stringify(sourceInspect.tables)) throw new Error("Backup table set does not match the source database");
		if (JSON.stringify(backupInspect.rowCounts) !== JSON.stringify(sourceInspect.rowCounts)) {
			throw new Error("Backup row counts do not match the source database");
		}
		const manifest = {
			format: BACKUP_FORMAT,
			createdAt: (options.now ?? new Date()).toISOString(),
			sourceFile: basename(sourcePath),
			backupFile,
			byteLength: statSync(temporaryBackupPath).size,
			sha256: sha256File(temporaryBackupPath),
			integrity: backupInspect.integrity,
			foreignKeyViolations: backupInspect.foreignKeyViolations,
			schemaVersion: backupInspect.schemaVersion,
			tables: backupInspect.tables,
			rowCounts: backupInspect.rowCounts,
			hmacAlgorithm: HMAC_ALGORITHM
		};
		manifest.hmac = signBackupManifest(manifest, hmacKey);
		writeFileDurable(temporaryManifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
		fsyncFile(temporaryBackupPath);
		renameSync(temporaryBackupPath, backupPath);
		chmodSync(backupPath, 0o600);
		try {
			renameSync(temporaryManifestPath, manifestPath);
			chmodSync(manifestPath, 0o600);
		} catch (error) {
			rmSync(backupPath, { force: true });
			throw error;
		}
		return { backupPath, manifestPath, manifest, integrity: backupInspect.integrity };
	} catch (error) {
		rmSync(temporaryBackupPath, { force: true });
		rmSync(temporaryManifestPath, { force: true });
		throw error;
	}
}

/**
 * Verifies the manifest HMAC, checksum, SQLite integrity, foreign keys, schema
 * version, table list, and row counts. Restores atomically through a mode 0600
 * temporary file and refuses to overwrite an existing target unless force is true.
 */
export function restoreLocalDatabase(options) {
	const backupPath = assertLocalPath(options.backupPath, "Backup");
	const manifestPath = assertLocalPath(options.manifestPath ?? `${backupPath}.manifest.json`, "Manifest");
	const targetPath = assertLocalPath(options.targetPath, "Target");
	const hmacKey = resolveBackupHmacKey(options);
	if (!existsSync(backupPath)) throw new Error("Backup file not found");
	if (!existsSync(manifestPath)) throw new Error("Backup manifest not found");
	if (existsSync(targetPath) && !options.force) throw new Error("Target file already exists; use force to replace it");

	let manifest;
	try {
		manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
	} catch {
		throw new Error("Backup manifest is not valid JSON");
	}
	validateManifestShape(manifest);
	if (!verifyBackupManifestHmac(manifest, hmacKey)) throw new Error("Backup manifest HMAC verification failed");
	const actualLength = statSync(backupPath).size;
	if (actualLength !== manifest.byteLength) throw new Error("Backup file size does not match the manifest");
	if (sha256File(backupPath) !== manifest.sha256) throw new Error("Backup checksum does not match the manifest");
	const backupInspect = inspectSqliteDatabase(backupPath);
	assertInspectionMatches(backupInspect, manifest);
	for (const table of requiredTablesForVersion(manifest.schemaVersion)) {
		if (!backupInspect.tables.includes(table)) throw new Error(`Backup is missing required table: ${table}`);
	}

	mkdirSync(dirname(targetPath), { recursive: true, mode: 0o700 });
	const temporaryPath = `${targetPath}.restore-${randomUUID()}.tmp`;
	const previousPath = `${targetPath}.previous-${randomUUID()}.tmp`;
	let movedPrevious = false;
	try {
		copyFileSync(backupPath, temporaryPath);
		chmodSync(temporaryPath, 0o600);
		fsyncFile(temporaryPath);
		const restoredInspect = inspectSqliteDatabase(temporaryPath);
		assertInspectionMatches(restoredInspect, manifest);
		if (existsSync(targetPath)) {
			renameSync(targetPath, previousPath);
			movedPrevious = true;
		}
		try {
			renameSync(temporaryPath, targetPath);
			chmodSync(targetPath, 0o600);
		} catch (error) {
			if (movedPrevious && existsSync(previousPath)) renameSync(previousPath, targetPath);
			movedPrevious = false;
			throw error;
		}
		if (movedPrevious) rmSync(previousPath, { force: true });
	} catch (error) {
		rmSync(temporaryPath, { force: true });
		if (movedPrevious && existsSync(previousPath)) {
			try { renameSync(previousPath, targetPath); } catch { /* keep previous copy */ }
		}
		throw error;
	}

	return {
		restoredTo: targetPath,
		integrity: "ok",
		foreignKeyViolations: backupInspect.foreignKeyViolations,
		schemaVersion: backupInspect.schemaVersion,
		tables: backupInspect.tables,
		rowCounts: backupInspect.rowCounts,
		sha256: manifest.sha256,
		hmacVerified: true
	};
}
