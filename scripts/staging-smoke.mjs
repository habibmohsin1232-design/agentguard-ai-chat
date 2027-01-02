#!/usr/bin/env node
import { runStagingSmoke } from "./lib/staging-smoke.mjs";

function parseArguments(argv) {
	const options = { baseUrl: process.env.STAGING_APP_URL ?? "", allowLive: false, help: false };
	for (let index = 0; index < argv.length; index++) {
		const value = argv[index];
		if (value === "--help" || value === "-h") options.help = true;
		else if (value === "--allow-live") options.allowLive = true;
		else if (value === "--base-url") {
			if (!argv[index + 1]) throw new Error("Missing value for --base-url");
			options.baseUrl = argv[++index];
		} else throw new Error(`Unknown argument: ${value}`);
	}
	return options;
}

try {
	const options = parseArguments(process.argv.slice(2));
	if (options.help) {
		console.log("Usage: STAGING_APP_URL=https://staging.example.com npm run smoke:staging -- --allow-live");
		console.log("Or pass --base-url https://staging.example.com. The explicit --allow-live flag is required before any network request.");
		process.exit(0);
	}
	if (!options.allowLive) {
		console.log(JSON.stringify({
			ready: false,
			remoteVerified: false,
			checks: [{ id: "target", status: "fail", code: "EXPLICIT_LIVE_CONFIRMATION_REQUIRED" }],
			note: "No network request was sent. Re-run with --allow-live after confirming the staging URL."
		}, null, 2));
		process.exit(1);
	}
	const report = await runStagingSmoke({ baseUrl: options.baseUrl });
	console.log(JSON.stringify(report, null, 2));
	process.exitCode = report.ready ? 0 : 1;
} catch {
	console.error(JSON.stringify({ ready: false, error: "Invalid staging smoke-test arguments. Use --help." }));
	process.exit(1);
}
