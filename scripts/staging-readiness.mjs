#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { parseEnvFile, runStagingReadiness } from "./lib/staging-readiness.mjs";

function parseArguments(argv) {
	const options = {};
	for (let index = 0; index < argv.length; index++) {
		const value = argv[index];
		if (value === "--help" || value === "-h") return { help: true };
		if (value === "--json") continue;
		if (value === "--config" || value === "--env-file" || value === "--migrations-dir" || value === "--local-db") {
			const next = argv[index + 1];
			if (!next) throw new Error(`Missing value for ${value}`);
			if (value === "--config") options.configPath = next;
			if (value === "--env-file") options.envFile = next;
			if (value === "--migrations-dir") options.migrationsDirectory = next;
			if (value === "--local-db") options.localDbPath = next;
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
		console.log("Usage: node scripts/staging-readiness.mjs [--config wrangler.jsonc] [--env-file .dev.vars] [--migrations-dir migrations] [--local-db path] [--json]");
		console.log("Checks staging readiness for D1, Workers AI, cookie/HSTS settings, email/origin, enterprise secrets, AI Gateway configuration, and migrations without making network calls or printing secret values.");
		process.exit(0);
	}
	let env = { ...process.env };
	if (options.envFile) {
		env = { ...env, ...parseEnvFile(readFileSync(options.envFile, "utf8")) };
	}
	const report = runStagingReadiness({
		configPath: options.configPath,
		migrationsDirectory: options.migrationsDirectory,
		localDbPath: options.localDbPath,
		env
	});
	console.log(JSON.stringify(report, null, 2));
	process.exitCode = report.ready ? 0 : 1;
} catch (error) {
	console.error(JSON.stringify({ error: error instanceof Error ? error.message : "Readiness check failed" }));
	process.exit(1);
}
