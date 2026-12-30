import { afterAll, afterEach, expect, test } from "vitest";
import { chromium, type Browser, type Page } from "playwright";
import { startE2eServer, type E2eServer } from "./server";

const PASSWORD = "known-password-123456";
let browser: Browser | null = null;
try {
	browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
} catch (error) {
	console.warn(`Browser E2E tests skipped: Chromium headless shell could not start (${error instanceof Error ? error.message : "unknown error"}).`);
}

const e2eTest = browser ? test : test.skip;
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
		await waitForText(page, "#assessment-result", "configuration risks found");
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
