import { describe, expect, it, vi } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { apiRequest, createTestEnv, flushContext, seedMembership, seedOrganization, seedSession, seedUser, sseStream } from "./helpers/platform";

async function setupChat() {
	const test = createTestEnv();
	const userA = await seedUser(test.db, { email: "user-a@example.test" });
	const userC = await seedUser(test.db, { email: "user-c@example.test" });
	const userB = await seedUser(test.db, { email: "user-b@example.test" });
	const orgA = seedOrganization(test.db, { name: "Chat Org A" });
	const orgB = seedOrganization(test.db, { name: "Chat Org B" });
	seedMembership(test.db, orgA.id, userA.id, "analyst");
	seedMembership(test.db, orgA.id, userC.id, "admin");
	seedMembership(test.db, orgB.id, userB.id, "analyst");
	const sessionA = await seedSession(test.db, { userId: userA.id, organizationId: orgA.id, token: "session-a" });
	const sessionC = await seedSession(test.db, { userId: userC.id, organizationId: orgA.id, token: "session-c" });
	const sessionB = await seedSession(test.db, { userId: userB.id, organizationId: orgB.id, token: "session-b" });
	return { test, userA, userC, userB, orgA, orgB, sessionA, sessionC, sessionB };
}

describe("persistent AI chat history", () => {
	it("stores conversation turns for the owning user without adding tenant IDs to the model prompt", async () => {
		const { test, orgA, sessionA } = await setupChat();
		try {
			const firstResponse = await handlePlatformRequest(apiRequest(`/api/orgs/${orgA.id}/chat`, {
				session: sessionA,
				body: { messages: [{ role: "user", content: "How do I log safely?" }] }
			}), test.env, test.ctx as never);
			expect(firstResponse.status).toBe(200);
			const conversationId = firstResponse.headers.get("x-agentguard-conversation-id");
			expect(conversationId).toBeTruthy();
			expect(await firstResponse.text()).toContain("Defensive guidance.");
			await flushContext(test.ctx);

			expect(test.aiCalls).toHaveLength(1);
			const aiInput = test.aiCalls[0].input as { messages: Array<{ role: string; content: string }> };
			expect(aiInput.messages[0].role).toBe("system");
			expect(aiInput.messages[0].content).toContain("AgentGuard Global");
			expect(aiInput.messages[0].content).not.toContain(orgA.id);
			expect(aiInput.messages[0].content).not.toContain("Organization context ID");
			expect(aiInput.messages[1]).toEqual({ role: "user", content: "How do I log safely?" });

			const listed = await handlePlatformRequest(apiRequest(`/api/orgs/${orgA.id}/chat/conversations`, {
				session: sessionA
			}), test.env, test.ctx as never);
			expect(listed.status).toBe(200);
			const listBody = await listed.json() as { conversations: Array<{ id: string; title: string }>; retentionDays: number };
			expect(listBody.retentionDays).toBe(30);
			expect(listBody.conversations.map(item => item.id)).toEqual([conversationId]);
			expect(listBody.conversations[0].title).toBe("How do I log safely?");

			const detail = await handlePlatformRequest(apiRequest(`/api/orgs/${orgA.id}/chat/conversations/${conversationId}`, {
				session: sessionA
			}), test.env, test.ctx as never);
			expect(detail.status).toBe(200);
			const detailBody = await detail.json() as { messages: Array<{ role: string; content: string }>; conversation: { expires_at: number; updated_at: number } };
			expect(detailBody.messages.map(message => [message.role, message.content])).toEqual([
				["user", "How do I log safely?"],
				["assistant", "Defensive guidance."]
			]);
			expect(detailBody.conversation.expires_at - detailBody.conversation.updated_at).toBe(30 * 24 * 60 * 60);

			const secondResponse = await handlePlatformRequest(apiRequest(`/api/orgs/${orgA.id}/chat`, {
				session: sessionA,
				body: {
					conversationId,
					messages: [
						{ role: "user", content: "How do I log safely?" },
						{ role: "assistant", content: "Defensive guidance." },
						{ role: "user", content: "What about retention?" }
					]
				}
			}), test.env, test.ctx as never);
			expect(secondResponse.status).toBe(200);
			expect(secondResponse.headers.get("x-agentguard-conversation-id")).toBe(conversationId);
			await secondResponse.text();
			await flushContext(test.ctx);
			const afterSecond = await handlePlatformRequest(apiRequest(`/api/orgs/${orgA.id}/chat/conversations/${conversationId}`, {
				session: sessionA
			}), test.env, test.ctx as never);
			const afterSecondBody = await afterSecond.json() as { messages: Array<{ role: string; content: string }> };
			expect(afterSecondBody.messages.map(message => [message.role, message.content])).toEqual([
				["user", "How do I log safely?"],
				["assistant", "Defensive guidance."],
				["user", "What about retention?"],
				["assistant", "Defensive guidance."]
			]);
		} finally {
			test.cleanup();
		}
	});

	it("enforces per-user and per-organization conversation isolation", async () => {
		const { test, orgA, orgB, sessionA, sessionC, sessionB } = await setupChat();
		try {
			const created = await handlePlatformRequest(apiRequest(`/api/orgs/${orgA.id}/chat`, {
				session: sessionA,
				body: { messages: [{ role: "user", content: "Private question" }] }
			}), test.env, test.ctx as never);
			const conversationId = created.headers.get("x-agentguard-conversation-id");
			await created.text();
			await flushContext(test.ctx);
			const callsAfterCreate = test.aiCalls.length;

			const sameOrgOtherUser = await handlePlatformRequest(apiRequest(`/api/orgs/${orgA.id}/chat/conversations/${conversationId}`, {
				session: sessionC
			}), test.env, test.ctx as never);
			expect(sameOrgOtherUser.status).toBe(404);
			const otherOrg = await handlePlatformRequest(apiRequest(`/api/orgs/${orgB.id}/chat/conversations/${conversationId}`, {
				session: sessionB
			}), test.env, test.ctx as never);
			expect(otherOrg.status).toBe(404);
			const crossTenantPath = await handlePlatformRequest(apiRequest(`/api/orgs/${orgA.id}/chat/conversations/${conversationId}`, {
				session: sessionB
			}), test.env, test.ctx as never);
			expect(crossTenantPath.status).toBe(404);
			const listOtherUser = await handlePlatformRequest(apiRequest(`/api/orgs/${orgA.id}/chat/conversations`, {
				session: sessionC
			}), test.env, test.ctx as never);
			expect((await listOtherUser.json() as { conversations: unknown[] }).conversations).toHaveLength(0);
			const hijack = await handlePlatformRequest(apiRequest(`/api/orgs/${orgA.id}/chat`, {
				session: sessionC,
				body: { conversationId, messages: [{ role: "user", content: "Try to append" }] }
			}), test.env, test.ctx as never);
			expect(hijack.status).toBe(404);
			expect(test.aiCalls).toHaveLength(callsAfterCreate);
		} finally {
			test.cleanup();
		}
	});

	it("deletes expired conversations on access and supports confirmed deletion", async () => {
		const { test, orgA, sessionA } = await setupChat();
		try {
			const first = await handlePlatformRequest(apiRequest(`/api/orgs/${orgA.id}/chat`, {
				session: sessionA,
				body: { messages: [{ role: "user", content: "Expire me" }] }
			}), test.env, test.ctx as never);
			const expiredId = first.headers.get("x-agentguard-conversation-id");
			await first.text();
			await flushContext(test.ctx);
			const past = Math.floor(Date.now() / 1000) - 10;
			test.db.execute("UPDATE chat_conversations SET expires_at = ? WHERE id = ?", past, expiredId);
			const listed = await handlePlatformRequest(apiRequest(`/api/orgs/${orgA.id}/chat/conversations`, {
				session: sessionA
			}), test.env, test.ctx as never);
			expect((await listed.json() as { conversations: unknown[] }).conversations).toHaveLength(0);
			expect(test.db.query("SELECT COUNT(*) AS count FROM chat_messages WHERE conversation_id = ?", expiredId)[0].count).toBe(0);

			const second = await handlePlatformRequest(apiRequest(`/api/orgs/${orgA.id}/chat`, {
				session: sessionA,
				body: { messages: [{ role: "user", content: "Delete me" }] }
			}), test.env, test.ctx as never);
			const deleteId = second.headers.get("x-agentguard-conversation-id");
			await second.text();
			await flushContext(test.ctx);
			const missingConfirm = await handlePlatformRequest(apiRequest(`/api/orgs/${orgA.id}/chat/conversations/${deleteId}`, {
				method: "DELETE",
				session: sessionA,
				body: {}
			}), test.env, test.ctx as never);
			expect(missingConfirm.status).toBe(400);
			const deleted = await handlePlatformRequest(apiRequest(`/api/orgs/${orgA.id}/chat/conversations/${deleteId}`, {
				method: "DELETE",
				session: sessionA,
				body: { confirm: true }
			}), test.env, test.ctx as never);
			expect(deleted.status).toBe(200);
			expect(test.db.query("SELECT COUNT(*) AS count FROM chat_conversations WHERE id = ?", deleteId)[0].count).toBe(0);
			expect(test.db.query("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'chat.history_deleted'", orgA.id)[0].count).toBe(1);
		} finally {
			test.cleanup();
		}
	});

	it("rejects invalid message shapes and removes failed new conversations", async () => {
		const test = createTestEnv({
			aiRun: async () => {
				throw new Error("model unavailable");
			}
		});
		const errorSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
		try {
			const user = await seedUser(test.db, { email: "chat-fail@example.test" });
			const org = seedOrganization(test.db, { name: "Failure Org" });
			seedMembership(test.db, org.id, user.id, "analyst");
			const session = await seedSession(test.db, { userId: user.id, organizationId: org.id });
			const endsWithAssistant = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/chat`, {
				session,
				body: { messages: [{ role: "assistant", content: "Not allowed" }] }
			}), test.env, test.ctx as never);
			expect(endsWithAssistant.status).toBe(400);
			const failed = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/chat`, {
				session,
				body: { messages: [{ role: "user", content: "Will fail" }] }
			}), test.env, test.ctx as never);
			expect(failed.status).toBe(502);
			expect(test.db.query("SELECT COUNT(*) AS count FROM chat_conversations")[0].count).toBe(0);
			const logged = errorSpy.mock.calls.flat().join(" ");
			expect(logged).not.toContain("Will fail");
			expect(logged).not.toContain("model unavailable");
		} finally {
			errorSpy.mockRestore();
			test.cleanup();
		}
	});
});

describe("SSE stream persistence helper", () => {
	it("keeps the test stream compatible with the API response format", async () => {
		const reader = sseStream("hello").getReader();
		const chunk = await reader.read();
		expect(new TextDecoder().decode(chunk.value)).toContain('"response":"hello"');
	});
});
