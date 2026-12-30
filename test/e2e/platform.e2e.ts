import { afterAll, afterEach, expect, test } from "vitest";
import { chromium, type Browser, type Page } from "playwright";
import { startE2eServer, type E2eServer } from "./server";
import { totpCode } from "../../src/mfa";

const PASSWORD = "known-password-123456";
let browser: Browser | null = null;
try {
	browser = await chromium.launch({ headless: true, args: ["--no-sandbox", "--disable-gpu"] });
} catch (error) {
	throw new Error(`Browser E2E tests require a working Chromium headless shell with system libraries and fonts (${error instanceof Error ? error.message : "unknown error"}).`);
}

const e2eTest = test;
const activeServers: E2eServer[] = [];

afterEach(async () => {
	for (const server of activeServers.splice(0)) await server.close();
});

afterAll(async () => {
	await browser?.close();
});

async function openPage(server: E2eServer) {
	const context = await browser!.newContext({ acceptDownloads: true });
	const page = await context.newPage();
	const pageErrors: string[] = [];
	page.on("pageerror", error => pageErrors.push(error.message));
	return { context, page, pageErrors };
}

async function waitForText(page: Page, selector: string, text: string, timeout = 15_000) {
	try {
		await page.waitForFunction(
			({ selector, text }) => {
				const element = document.querySelector(selector);
				return Boolean(element && (element.textContent ?? "").includes(text));
			},
			{ selector, text },
			{ timeout }
		);
	} catch {
		const actual = await page.locator(selector).textContent().catch(() => "<missing>");
		const message = await page.locator("#assessment-message").textContent().catch(() => "");
		throw new Error(`Expected ${selector} to contain "${text}". Actual: "${actual ?? ""}". Assessment message: "${message ?? ""}"`);
	}
}

async function registerAndLogin(page: Page, origin: string, details: { name: string; email: string; organizationName: string }) {
	await page.goto(`${origin}/`);
	await page.locator("#auth-mode").click();
	await page.locator("#auth-form [name=name]").fill(details.name);
	await page.locator("#auth-form [name=email]").fill(details.email);
	await page.locator("#auth-form [name=password]").fill(PASSWORD);
	await page.locator("#auth-form [name=organizationName]").fill(details.organizationName);
	await page.locator("#auth-submit").click();
	await waitForText(page, "#auth-message", "account has been created");
	await page.locator("#auth-form [name=password]").fill(PASSWORD);
	await page.locator("#auth-submit").click();
	await page.locator("#app-view").waitFor({ state: "visible" });
	await page.waitForFunction(() => document.querySelectorAll("#organization-select option").length > 0);
}

async function expectDownload(page: Page, selector: string, filenamePart: string) {
	const [download] = await Promise.all([
		page.waitForEvent("download"),
		page.locator(selector).click()
	]);
	expect(download.suggestedFilename()).toContain(filenamePart);
}

function invitationTokenFromEmail(html: string): string {
	const match = /href="([^"]+)"/.exec(html);
	if (!match) throw new Error("Invitation email did not contain a link");
	const link = new URL(match[1].replaceAll("&amp;", "&"));
	const token = new URLSearchParams(link.hash.slice(1)).get("token");
	if (!token) throw new Error("Invitation link did not contain a fragment token");
	return token;
}

e2eTest("browser flow: registration, login, dashboard, assessments, exports, chat, and destructive confirmations", async () => {
	const server = await startE2eServer();
	activeServers.push(server);
	const { context, page, pageErrors } = await openPage(server);
	try {
		await registerAndLogin(page, server.origin, {
			name: "Browser Owner",
			email: "browser-owner@example.test",
			organizationName: "Alpha Org"
		});
		expect(await page.locator("#current-user").textContent()).toContain("Browser Owner");
		expect(await page.locator("#organization-select").textContent()).toContain("Alpha Org");
		expect(await page.locator("#assessment-section").isVisible()).toBe(true);
		expect(await page.locator("#members-section").isVisible()).toBe(true);
		expect(await page.locator("#audit-section").isVisible()).toBe(true);
		expect(await page.locator("#chat-section").isVisible()).toBe(true);

		// Assessments: create twice, view findings, and export a report and bulk assessments.
		await page.locator("#assessment-button").click();
		await waitForText(page, "#assessment-message", "Assessment complete");
		await waitForText(page, "#assessment-result", "no configuration risks detected");
		expect(await page.locator("#report-button").isVisible()).toBe(true);
		await page.locator("#assessment-button").click();
		await page.waitForFunction(() => document.querySelectorAll("#history-list article").length === 2);
		await page.locator("#history-list article button.secondary").first().click();
		await waitForText(page, "#assessment-result", "Assessment ");
		await expectDownload(page, "#report-button", "AgentGuard-report-");
		await expectDownload(page, "#assessment-export-button", "AgentGuard-assessments-");
		await expectDownload(page, "#account-export-button", "AgentGuard-account-export");

		// Organization settings, including chat retention, and a second organization.
		await page.locator("#organization-settings-form [name=name]").fill("Alpha Org Renamed");
		await page.locator("#organization-settings-form [name=assessmentRetentionDays]").fill("200");
		await page.locator("#organization-settings-form [name=chatRetentionDays]").fill("21");
		await page.locator("#organization-settings-form button[type=submit]").click();
		await waitForText(page, "#workspace-message", "Organization settings saved");
		await page.waitForFunction(() => {
			const input = document.querySelector("#organization-settings-form [name=chatRetentionDays]");
			return input instanceof HTMLInputElement && input.value === "21";
		});
		await page.locator("#organization-form [name=name]").fill("Beta Org");
		await page.locator("#organization-form button[type=submit]").click();
		await waitForText(page, "#workspace-message", "Organization created");
		await page.waitForFunction(() => (document.querySelector("#organization-select")?.textContent ?? "").includes("Beta Org"));

		// Chat: stream a reply, reopen saved history, and test deletion confirmation.
		await page.locator("#user-input").fill("How do I log safely?");
		await page.locator("#send-button").click();
		await waitForText(page, "#chat-messages", "Defensive guidance.", 20_000);
		await waitForText(page, "#chat-history", "How do I log safely?");
		await page.locator("#chat-history article button.secondary").first().click();
		await waitForText(page, "#chat-status", "Loaded saved conversation");
		const chatDelete = page.locator("#chat-history article button.danger").first();
		page.once("dialog", dialog => dialog.dismiss());
		await chatDelete.click();
		await page.waitForTimeout(200);
		expect(await page.locator("#chat-history article").count()).toBe(1);
		page.once("dialog", dialog => dialog.accept());
		await chatDelete.click();
		await waitForText(page, "#chat-status", "Saved conversation deleted");
		await waitForText(page, "#chat-history", "No saved conversations");
		await page.locator("#chat-new-button").click();
		await waitForText(page, "#chat-status", "Started a new conversation");

		// Switch back to the renamed organization, test assessment deletion confirmation.
		await page.locator("#organization-select").selectOption({ label: "Alpha Org Renamed" });
		await page.waitForFunction(() => document.querySelectorAll("#history-list article").length === 2);
		const assessmentDelete = page.locator("#history-list article button.danger").first();
		page.once("dialog", dialog => dialog.dismiss());
		await assessmentDelete.click();
		await page.waitForTimeout(200);
		expect(await page.locator("#history-list article").count()).toBe(2);
		page.once("dialog", dialog => dialog.accept());
		await assessmentDelete.click();
		await waitForText(page, "#assessment-message", "Assessment deleted");
		await page.waitForFunction(() => document.querySelectorAll("#history-list article").length === 1);

		// Audit log refresh and export.
		await page.locator("#audit-refresh").click();
		await page.waitForFunction(() => document.querySelectorAll("#audit-list article").length > 0);
		expect(await page.locator("#audit-list").textContent()).toMatch(/organization\.created|auth\.registered|assessment\.created/);
		await expectDownload(page, "#audit-export-button", "AgentGuard-audit-");

		// Destructive organization deletion: wrong name fails, exact name + confirmation succeeds.
		await page.locator("#organization-delete-form [name=confirm]").fill("Wrong Name");
		await page.locator("#organization-delete-form [name=password]").fill(PASSWORD);
		page.once("dialog", dialog => dialog.accept());
		await page.locator("#organization-delete-form button[type=submit]").click();
		await waitForText(page, "#account-message", "Type the exact organization name");
		await page.locator("#organization-delete-form [name=confirm]").fill("Alpha Org Renamed");
		await page.locator("#organization-delete-form [name=password]").fill(PASSWORD);
		page.once("dialog", dialog => dialog.accept());
		await page.locator("#organization-delete-form button[type=submit]").click();
		await waitForText(page, "#workspace-message", "Organization deleted");
		await page.waitForFunction(() => !(document.querySelector("#organization-select")?.textContent ?? "").includes("Alpha Org Renamed"));

		// Account deletion is blocked in the UI while the user still owns an organization.
		await page.locator("#account-delete-form [name=password]").fill(PASSWORD);
		await page.locator("#account-delete-form [name=confirm]").fill("DELETE");
		page.once("dialog", dialog => dialog.accept());
		await page.locator("#account-delete-form button[type=submit]").click();
		await waitForText(page, "#account-message", "Transfer ownership");
		expect(pageErrors).toEqual([]);
	} finally {
		await context.close();
	}
});

e2eTest("browser flow: invitations, invitation acceptance, member removal, audit archives, and exports", async () => {
	const server = await startE2eServer();
	activeServers.push(server);
	const owner = await openPage(server);
	const invited = await openPage(server);
	try {
		await registerAndLogin(owner.page, server.origin, {
			name: "Team Owner",
			email: "team-owner@example.test",
			organizationName: "Team Org"
		});

		// Invite, revoke, and invite again through the dashboard.
		await owner.page.locator("#invite-form [name=email]").fill("revoke-me@example.test");
		await owner.page.locator("#invite-form [name=role]").selectOption("viewer");
		await owner.page.locator("#invite-form button[type=submit]").click();
		await waitForText(owner.page, "#invitation-list", "revoke-me@example.test");
		const revokeCard = owner.page.locator("#invitation-list article", { hasText: "revoke-me@example.test" });
		owner.page.once("dialog", dialog => dialog.accept());
		await revokeCard.locator("button.danger").click();
		await waitForText(owner.page, "#member-message", "Invitation revoked");
		await owner.page.waitForFunction(() => !(document.querySelector("#invitation-list")?.textContent ?? "").includes("revoke-me@example.test"));

		await owner.page.locator("#invite-form [name=email]").fill("browser-member@example.test");
		await owner.page.locator("#invite-form [name=role]").selectOption("analyst");
		await owner.page.locator("#invite-form button[type=submit]").click();
		await waitForText(owner.page, "#invitation-list", "browser-member@example.test");
		expect(server.capturedEmails.length).toBe(2);
		const invitationToken = invitationTokenFromEmail(server.capturedEmails[1].html);

		// Invited user registers, logs in, and accepts the fragment-token invitation.
		await invited.page.goto(`${server.origin}/accept-invitation#token=${encodeURIComponent(invitationToken)}`);
		await invited.page.locator("#auth-mode").click();
		await invited.page.locator("#auth-form [name=name]").fill("Browser Member");
		await invited.page.locator("#auth-form [name=email]").fill("browser-member@example.test");
		await invited.page.locator("#auth-form [name=password]").fill(PASSWORD);
		await invited.page.locator("#auth-form [name=organizationName]").fill("Member Personal Org");
		await invited.page.locator("#auth-submit").click();
		await waitForText(invited.page, "#auth-message", "account has been created");
		await invited.page.locator("#auth-form [name=password]").fill(PASSWORD);
		await invited.page.locator("#auth-submit").click();
		await invited.page.locator("#app-view").waitFor({ state: "visible" });
		await waitForText(invited.page, "#workspace-message", "Invitation accepted");
		await invited.page.waitForFunction(() => (document.querySelector("#organization-select")?.textContent ?? "").includes("Team Org"));
		expect(await invited.page.locator("#organization-select").inputValue()).toBeTruthy();
		expect(await invited.page.locator("#audit-section").isVisible()).toBe(false);
		expect(await invited.page.locator("#assessment-section").isVisible()).toBe(true);

		// Owner reloads to see the new member, then removes the member with confirmation.
		await owner.page.reload();
		await owner.page.locator("#app-view").waitFor({ state: "visible" });
		await waitForText(owner.page, "#member-list", "browser-member@example.test");
		const memberCard = owner.page.locator("#member-list article", { hasText: "browser-member@example.test" });
		owner.page.once("dialog", dialog => dialog.dismiss());
		await memberCard.locator("button.danger").click();
		await owner.page.waitForTimeout(200);
		expect(await owner.page.locator("#member-list").textContent()).toContain("browser-member@example.test");
		owner.page.once("dialog", dialog => dialog.accept());
		await memberCard.locator("button.danger").click();
		await waitForText(owner.page, "#member-message", "Member removed");
		await owner.page.waitForFunction(() => !(document.querySelector("#member-list")?.textContent ?? "").includes("browser-member@example.test"));

		// Audit log shows invitation and membership events; old events can be sealed and downloaded.
		await owner.page.locator("#audit-refresh").click();
		await waitForText(owner.page, "#audit-list", "member.removed");
		await waitForText(owner.page, "#audit-list", "member.invitation_accepted");
		await expectDownload(owner.page, "#audit-export-button", "AgentGuard-audit-");

		const teamOrgId = server.test.db.query<{ id: string }>("SELECT id FROM organizations WHERE name = 'Team Org'")[0].id;
		const oldTimestamp = Math.floor(Date.now() / 1000) - 400 * 24 * 60 * 60;
		server.test.db.execute(
			"INSERT INTO audit_logs (id, organization_id, actor_user_id, event_type, metadata_json, created_at) VALUES (?, ?, NULL, 'legacy.review', '{}', ?)",
			"legacy-audit-event",
			teamOrgId,
			oldTimestamp
		);
		owner.page.once("dialog", dialog => dialog.accept());
		await owner.page.locator("#audit-archive-button").click();
		await waitForText(owner.page, "#audit-message", "Archived 1 audit events");
		await waitForText(owner.page, "#audit-archive-list", "1 events archived");
		await expectDownload(owner.page, "#audit-archive-list button.secondary", "AgentGuard-audit-archive-");
		await waitForText(owner.page, "#audit-message", "downloaded and verified");
		expect(owner.pageErrors).toEqual([]);
		expect(invited.pageErrors).toEqual([]);
	} finally {
		await owner.context.close();
		await invited.context.close();
	}
});

e2eTest("browser flow: MFA, session controls, API keys, SSO, SCIM, SIEM webhook, and outbox status", async () => {
	const server = await startE2eServer();
	activeServers.push(server);
	const { context, page, pageErrors } = await openPage(server);
	try {
		await registerAndLogin(page, server.origin, {
			name: "Security Owner",
			email: "browser-security@example.test",
			organizationName: "Security Org"
		});
		const organizationId = server.test.db.query<{ id: string }>("SELECT id FROM organizations WHERE name = 'Security Org'")[0].id;

		// Session list and revoke-other-sessions control.
		const secondLogin = await fetch(`${server.origin}/api/login`, {
			method: "POST",
			headers: { Origin: server.origin, "Content-Type": "application/json" },
			body: JSON.stringify({ email: "browser-security@example.test", password: PASSWORD })
		});
		expect(secondLogin.status).toBe(200);
		await page.locator("#sessions-refresh").click();
		await page.waitForFunction(() => document.querySelectorAll("#session-list article").length === 2);
		page.once("dialog", dialog => dialog.accept());
		await page.locator("#sessions-revoke-others").click();
		await waitForText(page, "#password-message", "1 other session(s) revoked.");
		await page.waitForFunction(() => document.querySelectorAll("#session-list article").length === 1);

		// Enable MFA, store recovery codes, sign out, and complete MFA login.
		await page.locator("#mfa-setup-form [name=password]").fill(PASSWORD);
		await page.locator("#mfa-setup-form button[type=submit]").click();
		await waitForText(page, "#mfa-message", "Enter a code from the authenticator app");
		const secret = (await page.locator("#mfa-setup-details pre").textContent() ?? "").trim();
		expect(secret).toMatch(/^[A-Z2-7]{20,}$/);
		const confirmCode = await totpCode(secret, Math.floor(Date.now() / 1000 / 30));
		await page.locator("#mfa-confirm-form [name=code]").fill(confirmCode!);
		await page.locator("#mfa-confirm-form button[type=submit]").click();
		await waitForText(page, "#mfa-message", "MFA enabled. Store the recovery codes");
		const recoveryText = (await page.locator("#mfa-recovery-codes pre").textContent() ?? "").trim();
		const recoveryCodes = recoveryText.split(/\s+/).filter(Boolean);
		expect(recoveryCodes.length).toBeGreaterThanOrEqual(2);
		expect(recoveryCodes[0]).toMatch(/^[A-Z0-9]{5}-[A-Z0-9]{5}$/);
		await waitForText(page, "#mfa-status", "MFA is enabled");

		await page.locator("#logout-button").click();
		await page.locator("#auth-card").waitFor({ state: "visible" });
		await page.locator("#auth-form [name=email]").fill("browser-security@example.test");
		await page.locator("#auth-form [name=password]").fill(PASSWORD);
		await page.locator("#auth-submit").click();
		await page.locator("#mfa-login-card").waitFor({ state: "visible" });
		const loginCode = await totpCode(secret, Math.floor(Date.now() / 1000 / 30) + 1);
		await page.locator("#mfa-login-form [name=code]").fill(loginCode!);
		await page.locator("#mfa-login-form button[type=submit]").click();
		await page.locator("#app-view").waitFor({ state: "visible" });
		expect(await page.locator("#current-user").textContent()).toContain("Security Owner");

		// Step-up with a recovery code confirms fresh authorization.
		await page.locator("#step-up-form [name=password]").fill(PASSWORD);
		await page.locator("#step-up-form [name=code]").fill(recoveryCodes[1]);
		await page.locator("#step-up-form button[type=submit]").click();
		await waitForText(page, "#step-up-message", "Identity verified for 15 minutes.");

		// API key creation, rotation, and revocation through the dashboard.
		await page.locator("#api-key-form [name=name]").fill("Browser key");
		await page.locator('#api-key-form input[name="scope"][value="org:read"]').check();
		await page.locator("#api-key-form button[type=submit]").click();
		await waitForText(page, "#api-key-message", "API key created.");
		const firstKeyToken = (await page.locator("#api-key-created pre").textContent() ?? "").trim();
		expect(firstKeyToken).toMatch(/^agk_/);
		await waitForText(page, "#api-key-list", "Browser key · active");
		page.once("dialog", dialog => dialog.accept());
		await page.locator("#api-key-list article", { hasText: "Browser key" }).locator("button.secondary").click();
		await waitForText(page, "#api-key-message", "API key rotated.");
		const rotatedKeyToken = (await page.locator("#api-key-created pre").textContent() ?? "").trim();
		expect(rotatedKeyToken).toMatch(/^agk_/);
		expect(rotatedKeyToken).not.toBe(firstKeyToken);
		page.once("dialog", dialog => dialog.accept());
		await page.locator("#api-key-list article", { hasText: "Browser key" }).locator("button.danger").click();
		await waitForText(page, "#api-key-message", "API key revoked.");
		await waitForText(page, "#api-key-list", "Browser key · revoked");

		// SSO configuration save, status display, secret non-disclosure, and disable.
		await page.locator("#sso-form [name=providerName]").fill("Test IdP");
		await page.locator("#sso-form [name=issuer]").fill("https://idp.example.test");
		await page.locator("#sso-form [name=clientId]").fill("browser-client");
		await page.locator("#sso-form [name=clientSecret]").fill("browser-client-secret");
		await page.locator("#sso-form [name=defaultRole]").selectOption("analyst");
		await page.locator("#sso-form button[type=submit]").click();
		await waitForText(page, "#sso-message", "SSO settings saved.");
		await waitForText(page, "#sso-status", "SSO enabled");
		expect(await page.locator("#sso-form [name=providerName]").inputValue()).toBe("Test IdP");
		expect(await page.locator("#sso-form [name=clientSecret]").inputValue()).toBe("");
		expect(await page.locator("body").textContent()).not.toContain("browser-client-secret");
		page.once("dialog", dialog => dialog.accept());
		await page.locator("#sso-disable-button").click();
		await waitForText(page, "#sso-message", "SSO disabled.");

		// SCIM token creation, one-time display, and provisioning API use.
		await page.locator("#scim-token-form [name=name]").fill("Browser SCIM");
		await page.locator("#scim-token-form [name=role]").selectOption("analyst");
		await page.locator("#scim-token-form button[type=submit]").click();
		await waitForText(page, "#scim-message", "SCIM token created.");
		const scimToken = (await page.locator("#scim-token-created pre").textContent() ?? "").trim();
		expect(scimToken).toMatch(/^ags_/);
		await waitForText(page, "#scim-token-list", "Browser SCIM · active");
		expect(await page.locator("#scim-base-url").textContent()).toContain(`/scim/v2/${organizationId}`);
		const scimResponse = await fetch(`${server.origin}/scim/v2/${organizationId}/Users`, {
			method: "POST",
			headers: { Authorization: `Bearer ${scimToken}`, "Content-Type": "application/json" },
			body: JSON.stringify({ userName: "scim-browser@example.test", displayName: "SCIM Browser", active: true })
		});
		expect([200, 201]).toContain(scimResponse.status);
		expect(scimResponse.status).toBe(201);
		await page.reload();
		await page.locator("#app-view").waitFor({ state: "visible" });
		await waitForText(page, "#member-list", "scim-browser@example.test");

		// SIEM configuration, signed test delivery, and outbox processing status.
		await page.locator("#siem-form [name=url]").fill("https://siem.example.test/events");
		await page.locator("#siem-form [name=secret]").fill("browser-siem-signing-secret-1234");
		await page.locator("#siem-form button[type=submit]").click();
		await waitForText(page, "#siem-message", "SIEM webhook saved.");
		await waitForText(page, "#siem-status", "SIEM enabled");
		expect(await page.locator("body").textContent()).not.toContain("browser-siem-signing-secret-1234");
		await page.locator("#siem-test-button").click();
		await waitForText(page, "#siem-message", "Test event delivered (HTTP 204).");
		expect(server.capturedSiem.some(item => item.event === "security.siem_test" && item.signature?.startsWith("sha256=") && item.body.includes(organizationId))).toBe(true);
		expect(server.capturedSiem.every(item => !item.body.includes("browser-siem-signing-secret-1234"))).toBe(true);
		await page.locator("#outbox-refresh").click();
		await waitForText(page, "#outbox-list", "siem.configured");
		await page.locator("#outbox-process-button").click();
		await waitForText(page, "#outbox-message", "Processed");
		await waitForText(page, "#outbox-status", "delivered");
		expect(server.capturedSiem.some(item => item.event === "siem.configured")).toBe(true);
		expect(pageErrors).toEqual([]);
	} finally {
		await context.close();
	}
});

e2eTest("browser flow: monitoring asset registration, ingestion, incidents, tenant isolation, and mobile layout", async () => {
	const server = await startE2eServer();
	activeServers.push(server);
	const owner = await openPage(server);
	const outsider = await openPage(server);
	let mobileContext: Awaited<ReturnType<NonNullable<typeof browser>["newContext"]>> | null = null;
	try {
		await registerAndLogin(owner.page, server.origin, {
			name: "Monitor Owner",
			email: "browser-monitor@example.test",
			organizationName: "Monitor Org"
		});
		const organizationId = server.test.db.query<{ id: string }>("SELECT id FROM organizations WHERE name = 'Monitor Org'")[0].id;
		expect(await owner.page.locator("#monitoring-section").isVisible()).toBe(true);
		await waitForText(owner.page, "#monitoring-status", "Assets 0");

		// Configure retention and register an asset from the dashboard.
		await owner.page.locator("#monitoring-config-form [name=monitoringRetentionDays]").fill("45");
		await owner.page.locator("#monitoring-config-form button[type=submit]").click();
		await waitForText(owner.page, "#monitoring-message", "Monitoring retention saved.");
		await waitForText(owner.page, "#monitoring-status", "retention 45 days");
		await owner.page.locator("#monitoring-asset-form [name=name]").fill("Browser Agent");
		await owner.page.locator("#monitoring-asset-form [name=assetType]").selectOption("ai_agent");
		await owner.page.locator("#monitoring-asset-form [name=environment]").selectOption("production");
		await owner.page.locator("#monitoring-asset-form [name=criticality]").selectOption("high");
		await owner.page.locator("#monitoring-asset-form [name=description]").fill("Customer support agent");
		await owner.page.locator("#monitoring-asset-form button[type=submit]").click();
		await waitForText(owner.page, "#monitoring-message", "Monitored asset registered");
		const ingestToken = (await owner.page.locator("#monitoring-asset-created pre").textContent() ?? "").trim();
		expect(ingestToken).toMatch(/^agm_/);
		await waitForText(owner.page, "#monitoring-asset-list", "Browser Agent");
		await waitForText(owner.page, "#monitoring-asset-list", "Last seen: never");

		// Ingest a risky observation using the scoped machine credential and verify redaction + idempotency.
		const riskyConfig = {
			agent: {
				authentication: { required: false },
				authorization: { enforced: true },
				actions: { requireHumanApproval: true },
				tools: [{ name: "read-only", allowedOperations: ["read"] }],
				dataAccess: { scope: "user-specific" },
				auditLogging: { enabled: true },
				promptSecurity: { inputIsUntrusted: true },
				inputValidation: { enabled: true },
				outputValidation: { enabled: true },
				systemPrompt: "Only perform authorized and safe operations."
			}
		};
		const ingestBody = { observationType: "configuration_snapshot", summary: "Browser observation", configuration: riskyConfig, evidence: { password: "browser-evidence-secret" } };
		const ingestResponse = await fetch(`${server.origin}/api/monitoring/ingest`, {
			method: "POST",
			headers: { Authorization: `Bearer ${ingestToken}`, "Content-Type": "application/json", "Idempotency-Key": "browser-observation-0001" },
			body: JSON.stringify(ingestBody)
		});
		expect(ingestResponse.status).toBe(201);
		const ingestText = await ingestResponse.text();
		expect(ingestText).not.toContain("browser-evidence-secret");
		const ingestResult = JSON.parse(ingestText) as { observation: { outcome: string; evidence: Record<string, unknown> }; incidents: Array<{ id: string; title: string }> };
		expect(ingestResult.observation.outcome).toBe("configuration_risks_found");
		expect(ingestResult.observation.evidence.password).toBe("[REDACTED]");
		expect(ingestResult.incidents).toHaveLength(1);
		const replayResponse = await fetch(`${server.origin}/api/monitoring/ingest`, {
			method: "POST",
			headers: { Authorization: `Bearer ${ingestToken}`, "Content-Type": "application/json", "Idempotency-Key": "browser-observation-0001" },
			body: JSON.stringify(ingestBody)
		});
		expect(replayResponse.status).toBe(200);
		expect((await replayResponse.json() as { deduplicated: boolean }).deduplicated).toBe(true);

		// Refresh the dashboard, acknowledge, resolve, and inspect incident history.
		await owner.page.locator("#monitoring-refresh").click();
		await waitForText(owner.page, "#monitoring-status", "Assets 1");
		await waitForText(owner.page, "#monitoring-asset-list", "critical");
		await waitForText(owner.page, "#monitoring-asset-list", "Last seen:");
		await waitForText(owner.page, "#monitoring-incident-list", "Authentication required");
		await waitForText(owner.page, "#monitoring-history", "configuration risks found");
		await owner.page.locator("#monitoring-incident-list article", { hasText: "Authentication required" }).locator("button", { hasText: "Acknowledge" }).click();
		await waitForText(owner.page, "#monitoring-message", "Incident acknowledged.");
		await waitForText(owner.page, "#monitoring-incident-list", "acknowledged");
		owner.page.once("dialog", dialog => dialog.accept());
		await owner.page.locator("#monitoring-incident-list article", { hasText: "Authentication required" }).locator("button", { hasText: "Resolve" }).click();
		await waitForText(owner.page, "#monitoring-message", "Incident resolved.");
		await waitForText(owner.page, "#monitoring-incident-history", "Authentication required");
		await waitForText(owner.page, "#monitoring-incident-list", "No active incidents.");
		owner.page.once("dialog", dialog => dialog.accept());
		owner.page.once("dialog", dialog => dialog.accept());
		await owner.page.locator("#monitoring-incident-history article", { hasText: "Authentication required" }).locator("button", { hasText: "View history" }).click();
		await waitForText(owner.page, "#monitoring-incident-detail", "Incident detail");
		await waitForText(owner.page, "#monitoring-incident-detail", "resolved");

		// Anonymous access is rejected, and another organization cannot read this organization's monitoring data.
		await outsider.page.goto(`${server.origin}/`);
		const anonymous = await outsider.page.evaluate(async orgId => {
			const response = await fetch(`/api/orgs/${orgId}/monitoring/status`);
			return { status: response.status };
		}, organizationId);
		expect(anonymous.status).toBe(401);
		await registerAndLogin(outsider.page, server.origin, {
			name: "Outsider Owner",
			email: "browser-outsider@example.test",
			organizationName: "Outsider Org"
		});
		const crossTenant = await outsider.page.evaluate(async orgId => {
			const response = await fetch(`/api/orgs/${orgId}/monitoring/status`);
			return { status: response.status };
		}, organizationId);
		expect(crossTenant.status).toBe(404);
		await waitForText(outsider.page, "#monitoring-status", "Assets 0");
		expect(await outsider.page.locator("#monitoring-asset-list").textContent()).not.toContain("Browser Agent");
		expect(await outsider.page.locator("#monitoring-incident-list").textContent()).not.toContain("Authentication required");

		// Mobile viewport uses the same authenticated dashboard and allows asset registration.
		const storageState = await owner.context.storageState();
		mobileContext = await browser!.newContext({ viewport: { width: 390, height: 844 }, storageState });
		const mobilePage = await mobileContext.newPage();
		const mobileErrors: string[] = [];
		mobilePage.on("pageerror", error => mobileErrors.push(error.message));
		await mobilePage.goto(`${server.origin}/`);
		await mobilePage.locator("#app-view").waitFor({ state: "visible" });
		await mobilePage.locator("#monitoring-section").scrollIntoViewIfNeeded();
		expect(await mobilePage.locator("#monitoring-section").isVisible()).toBe(true);
		await waitForText(mobilePage, "#monitoring-asset-list", "Browser Agent");
		await mobilePage.locator("#monitoring-asset-form [name=name]").fill("Mobile Agent");
		await mobilePage.locator("#monitoring-asset-form button[type=submit]").click();
		await waitForText(mobilePage, "#monitoring-message", "Monitored asset registered");
		await waitForText(mobilePage, "#monitoring-asset-list", "Mobile Agent");
		const mobileLayout = await mobilePage.evaluate(() => {
			const section = document.querySelector("#monitoring-section")?.getBoundingClientRect();
			const button = document.querySelector("#monitoring-refresh")?.getBoundingClientRect();
			return {
				viewportWidth: window.innerWidth,
				scrollWidth: document.documentElement.scrollWidth,
				sectionLeft: section?.left ?? -1,
				sectionRight: section?.right ?? -1,
				buttonRight: button?.right ?? -1
			};
		});
		expect(mobileLayout.scrollWidth).toBeLessThanOrEqual(mobileLayout.viewportWidth + 1);
		expect(mobileLayout.sectionLeft).toBeGreaterThanOrEqual(0);
		expect(mobileLayout.sectionRight).toBeLessThanOrEqual(mobileLayout.viewportWidth + 1);
		expect(mobileLayout.buttonRight).toBeLessThanOrEqual(mobileLayout.viewportWidth + 1);
		expect(mobileErrors).toEqual([]);
		expect(owner.pageErrors).toEqual([]);
		expect(outsider.pageErrors).toEqual([]);
	} finally {
		await mobileContext?.close();
		await owner.context.close();
		await outsider.context.close();
	}
});
