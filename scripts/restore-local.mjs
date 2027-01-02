#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { restoreLocalDatabase } from "./lib/backup.mjs";

function parseArguments(argv) {
	const options = {};
	for (let index = 0; index < argv.length; index++) {
		const value = argv[index];
		if (value === "--help" || value === "-h") return { help: true };
		if (value === "--force") {
			options.force = true;
			continue;
		}
		if (value === "--backup" || value === "--manifest" || value === "--target" || value === "--hmac-key-file") {
			const next = argv[index + 1];
			if (!next) throw new Error(`Missing value for ${value}`);
			if (value === "--backup") options.backupPath = next;
			if (value === "--manifest") options.manifestPath = next;
			if (value === "--target") options.targetPath = next;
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
		console.log("Usage: BACKUP_HMAC_KEY=<secret> node scripts/restore-local.mjs --backup <backup.sqlite> --manifest <manifest.json> --target <new.sqlite> [--force] [--hmac-key-file <path>]");
		console.log("Verifies manifest HMAC, checksum, SQLite integrity, foreign keys, schema version, tables, and row counts before restoring atomically. It never calls Cloudflare or stores the HMAC key.");
		process.exit(0);
	}
	if (!options.backupPath || !options.targetPath) {
		throw new Error("--backup and --target are required");
	}
	if (options.hmacKeyFile) {
		try { options.hmacKey = readFileSync(options.hmacKeyFile, "utf8").trim(); } catch { throw new Error("HMAC key file is unreadable"); }
	}
	const result = restoreLocalDatabase(options);
	console.log(JSON.stringify(result, null, 2));
} catch (error) {
	console.error(JSON.stringify({ error: error instanceof Error ? error.message : "Restore failed" }));
	process.exit(1);
}
