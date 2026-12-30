import { describe, expect, it } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { apiRequest, createTestEnv, flushContext, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

async function createChat(test: ReturnType<typeof createTestEnv>, orgId: string, session: { token: string; csrf: string }, content = "Retention question") {
	const response = await handlePlatformRequest(apiRequest(`/api/orgs/${orgId}/chat`, {
		session,
		body: { messages: [{ role: "user", content }] }
	}), test.env, test.ctx as never);
	expect(response.status).toBe(200);
	const conversationId = response.headers.get("x-agentguard-conversation-id") as string;
	await response.text();
	await flushContext(test.ctx);
	expect(conversationId).toBeTruthy();
	return conversationId;
}

describe("configurable chat retention", () => {
	it("uses a 30-day safe default and validates deployment overrides", async () => {
		const cases: Array<[string | undefined, number]> = [
			[undefined, 30],
			["14", 14],
			["365", 365],
			["0", 30],
			["366", 30],
			["abc", 30],
			["1.5", 30],
			["-5", 30],
			[" 21 ", 21]
		];
		for (const [chatRetentionDays, expectedDays] of cases) {
			const test = createTestEnv({ chatRetentionDays });
			try {
				const user = await seedUser(test.db, { email: "retention-user@example.test" });
				const org = seedOrganization(test.db, { name: "Retention Org" });
				seedMembership(test.db, org.id, user.id, "analyst");
				const session = await seedSession(test.db, { userId: user.id, organizationId: org.id });
				const listed = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/chat/conversations`, { session }), test.env, test.ctx as never);
				expect(listed.status).toBe(200);
				expect((await listed.json() as { retentionDays: number }).retentionDays).toBe(expectedDays);
				const conversationId = await createChat(test, org.id, session);
				const detail = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/chat/conversations/${conversationId}`, { session }), test.env, test.ctx as never);
				const body = await detail.json() as { conversation: { expires_at: number; updated_at: number }; retentionDays: number };
				expect(body.retentionDays).toBe(expectedDays);
				expect(body.conversation.expires_at - body.conversation.updated_at).toBe(expectedDays * 24 * 60 * 60);
			} finally {
				test.cleanup();
			}
		}
	});

	it("validates organization chat retention settings and falls back to the deployment default", async () => {
		const test = createTestEnv({ chatRetentionDays: "14" });
		try {
			const user = await seedUser(test.db, { email: "org-retention@example.test" });
			const otherOwner = await seedUser(test.db, { email: "org-retention-other@example.test" });
			const org = seedOrganization(test.db, { name: "Configurable Org" });
			const otherOrg = seedOrganization(test.db, { name: "Other Configurable Org" });
			seedMembership(test.db, org.id, user.id, "owner");
			seedMembership(test.db, otherOrg.id, otherOwner.id, "owner");
			const session = await seedSession(test.db, { userId: user.id, organizationId: org.id, token: "retention-owner-session" });
			const otherSession = await seedSession(test.db, { userId: otherOwner.id, organizationId: otherOrg.id, token: "retention-other-session" });

			for (const invalid of [0, 366, "30", 1.5, -1]) {
				const response = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}`, {
					method: "PATCH",
					session,
					body: { chatRetentionDays: invalid }
				}), test.env, test.ctx as never);
				expect(response.status).toBe(400);
			}
			const crossTenant = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}`, {
				method: "PATCH",
				session: otherSession,
				body: { chatRetentionDays: 10 }
			}), test.env, test.ctx as never);
			expect(crossTenant.status).toBe(404);

			const updated = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}`, {
				method: "PATCH",
				session,
				body: { chatRetentionDays: 45 }
			}), test.env, test.ctx as never);
			expect(updated.status).toBe(200);
			const updatedBody = await updated.json() as Record<string, unknown>;
			expect(updatedBody.chat_retention_days).toBe(45);
			expect(updatedBody.effective_chat_retention_days).toBe(45);
			expect(test.db.query<{ chat_retention_days: number }>("SELECT chat_retention_days FROM organizations WHERE id = ?", org.id)[0].chat_retention_days).toBe(45);

			const orgDetail = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}`, { session }), test.env, test.ctx as never);
			const orgBody = await orgDetail.json() as { chat_retention_days: number | null; effective_chat_retention_days: number };
			expect(orgBody.chat_retention_days).toBe(45);
			expect(orgBody.effective_chat_retention_days).toBe(45);
			const listed = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/chat/conversations`, { session }), test.env, test.ctx as never);
			expect((await listed.json() as { retentionDays: number }).retentionDays).toBe(45);
			const conversationId = await createChat(test, org.id, session, "Forty five day conversation");
			const detail = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/chat/conversations/${conversationId}`, { session }), test.env, test.ctx as never);
			const detailBody = await detail.json() as { conversation: { expires_at: number; updated_at: number } };
			expect(detailBody.conversation.expires_at - detailBody.conversation.updated_at).toBe(45 * 24 * 60 * 60);

			const reset = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}`, {
				method: "PATCH",
				session,
				body: { chatRetentionDays: null }
			}), test.env, test.ctx as never);
			expect(reset.status).toBe(200);
			const resetBody = await reset.json() as { chat_retention_days: number | null; effective_chat_retention_days: number };
			expect(resetBody.chat_retention_days).toBeNull();
			expect(resetBody.effective_chat_retention_days).toBe(14);
			expect(test.db.query<{ chat_retention_days: number | null }>("SELECT chat_retention_days FROM organizations WHERE id = ?", org.id)[0].chat_retention_days).toBeNull();
			const listedAfterReset = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/chat/conversations`, { session }), test.env, test.ctx as never);
			expect((await listedAfterReset.json() as { retentionDays: number }).retentionDays).toBe(14);
			const secondConversation = await createChat(test, org.id, session, "Default day conversation");
			const secondDetail = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/chat/conversations/${secondConversation}`, { session }), test.env, test.ctx as never);
			const secondBody = await secondDetail.json() as { conversation: { expires_at: number; updated_at: number } };
			expect(secondBody.conversation.expires_at - secondBody.conversation.updated_at).toBe(14 * 24 * 60 * 60);
		} finally {
			test.cleanup();
		}
	});

	it("applies reduced retention only to the owning organization and leaves other tenants untouched", async () => {
		const test = createTestEnv({ chatRetentionDays: "30" });
		try {
			const userA = await seedUser(test.db, { email: "retention-a@example.test" });
			const userB = await seedUser(test.db, { email: "retention-b@example.test" });
			const orgA = seedOrganization(test.db, { name: "Retention Tenant A" });
			const orgB = seedOrganization(test.db, { name: "Retention Tenant B" });
			seedMembership(test.db, orgA.id, userA.id, "owner");
			seedMembership(test.db, orgB.id, userB.id, "owner");
			const sessionA = await seedSession(test.db, { userId: userA.id, organizationId: orgA.id, token: "retention-a-session" });
			const sessionB = await seedSession(test.db, { userId: userB.id, organizationId: orgB.id, token: "retention-b-session" });

			const conversationA = await createChat(test, orgA.id, sessionA, "Tenant A private");
			const conversationB = await createChat(test, orgB.id, sessionB, "Tenant B private");
			const updated = await handlePlatformRequest(apiRequest(`/api/orgs/${orgA.id}`, {
				method: "PATCH",
				session: sessionA,
				body: { chatRetentionDays: 1 }
			}), test.env, test.ctx as never);
			expect(updated.status).toBe(200);
			const oldActivity = Math.floor(Date.now() / 1000) - 2 * 86400;
			test.db.execute("UPDATE chat_conversations SET updated_at = ? WHERE id IN (?, ?)", oldActivity, conversationA, conversationB);

			const listedA = await handlePlatformRequest(apiRequest(`/api/orgs/${orgA.id}/chat/conversations`, { session: sessionA }), test.env, test.ctx as never);
			const listedABody = await listedA.json() as { conversations: Array<{ id: string }>; retentionDays: number };
			expect(listedABody.retentionDays).toBe(1);
			expect(listedABody.conversations).toEqual([]);
			expect(test.db.query("SELECT COUNT(*) AS count FROM chat_messages WHERE conversation_id = ?", conversationA)[0].count).toBe(0);

			const listedB = await handlePlatformRequest(apiRequest(`/api/orgs/${orgB.id}/chat/conversations`, { session: sessionB }), test.env, test.ctx as never);
			const listedBBody = await listedB.json() as { conversations: Array<{ id: string }>; retentionDays: number };
			expect(listedBBody.retentionDays).toBe(30);
			expect(listedBBody.conversations.map(item => item.id)).toEqual([conversationB]);
			expect(test.db.query("SELECT COUNT(*) AS count FROM chat_messages WHERE conversation_id = ?", conversationB)[0].count).toBe(2);
		} finally {
			test.cleanup();
		}
	});
});
