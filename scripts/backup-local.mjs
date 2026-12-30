#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { backupLocalDatabase } from "./lib/backup.mjs";

function parseArguments(argv) {
	const options = {};
	for (let index = 0; index < argv.length; index++) {
		const value = argv[index];
		if (value === "--help" || value === "-h") return { help: true };
		if (value === "--source" || value === "--output" || value === "--label" || value === "--hmac-key-file") {
			const next = argv[index + 1];
			if (!next) throw new Error(`Missing value for ${value}`);
			if (value === "--source") options.sourcePath = next;
			if (value === "--output") options.outputDirectory = next;
			if (value === "--label") options.label = next;
			if (value === "--hmac-key-file") options.hmacKeyFile = next;
			index++;
		} else {
			throw new Error(`Unknown argument: ${value}`);
		}
	}
	return options;
}

try {
	const options = parseArguments(process.argv.slice(2));
	if (options.help) {
		console.log("Usage: BACKUP_HMAC_KEY=<secret> node scripts/backup-local.mjs --source <local.sqlite> --output <directory> [--label <name>] [--hmac-key-file <path>]");
		console.log("Creates a verified local/test SQLite backup with mode 0600 files, an HMAC-signed manifest, atomic writes, integrity checks, and foreign-key checks. It never calls Cloudflare or stores the HMAC key.");
		process.exit(0);
	}
	if (!options.sourcePath || !options.outputDirectory) {
		throw new Error("--source and --output are required");
	}
	if (options.hmacKeyFile) {
		try { options.hmacKey = readFileSync(options.hmacKeyFile, "utf8").trim(); } catch { throw new Error("HMAC key file is unreadable"); }
	}
	const result = backupLocalDatabase(options);
	console.log(JSON.stringify({
		backupPath: result.backupPath,
		manifestPath: result.manifestPath,
		integrity: result.integrity,
		schemaVersion: result.manifest.schemaVersion,
		foreignKeyViolations: result.manifest.foreignKeyViolations,
		rowCounts: result.manifest.rowCounts,
		sha256: result.manifest.sha256,
		hmacAlgorithm: result.manifest.hmacAlgorithm
	}, null, 2));
} catch (error) {
	console.error(JSON.stringify({ error: error instanceof Error ? error.message : "Backup failed" }));
	process.exit(1);
}
