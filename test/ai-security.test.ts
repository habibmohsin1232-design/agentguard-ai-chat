			test.cleanup();
		}
	});
});

describe("Agent workflow tracing and intent analysis", () => {
	it("records traces, reconstructs steps and flags intent scope expansion", async () => {
		const { test, org, otherOrg, ownerSession, otherSession } = await setup();
		try {
			const invalid = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/ai/traces`, { session: ownerSession, body: { traceRef: "t-1", steps: [{ stepType: "not_a_step", name: "x" }] } }), test.env, test.ctx as never);
			expect(invalid.status).toBe(400);

			const created = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/ai/traces`, {
				session: ownerSession,
				body: {
					traceRef: "trace-demo-1",
					intent: "read the daily status report",
					status: "completed",
					actorType: "agent",
					steps: [
						{ stepType: "request", name: "receive request" },
						{ stepType: "reasoning", name: "plan" },
						{ stepType: "tool_call", name: "delete_customer_records", target: "crm" },
						{ stepType: "response", name: "respond" }
					]
				}
			}), test.env, test.ctx as never);
			expect(created.status).toBe(201);
			const createdBody = await created.json() as { trace: { id: string; toolCallCount: number }; analysis: { intentAlignment: string; riskSeverity: string; privilegedCount: number } };
			expect(createdBody.analysis.intentAlignment).toBe("scope_expansion");
			expect(createdBody.analysis.privilegedCount).toBe(1);
			expect(createdBody.trace.toolCallCount).toBe(1);
			expect(["medium", "high"]).toContain(createdBody.analysis.riskSeverity);

			const secretBearingTrace = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/ai/traces`, {
				session: ownerSession,
				body: {
					traceRef: "trace-secret-agm_abcdefgh1234567890",
					intent: "read account password=hunter2secretvalue",
					actorRef: "Bearer agm_abcdefgh1234567890",
					summary: "provider token sk_test_12345678901234567890",
					steps: [{
						stepType: "tool_call",
						name: "lookup api_key=sk_live_12345678901234567890",
						target: "https://example.test/run?access_token=supersecret123456",
						evidence: { password: "hunter2secretvalue", response: "Bearer agm_abcdefgh1234567890" }
					}]
				}
			}), test.env, test.ctx as never);
			expect(secretBearingTrace.status).toBe(201);
			const storedTrace = test.db.query<{ trace_ref: string; intent: string; actor_ref: string | null; summary: string }>(
				"SELECT trace_ref, intent, actor_ref, summary FROM ai_traces WHERE organization_id = ? AND trace_ref LIKE 'trace-secret-%'",
				org.id
			)[0];
			const storedStep = test.db.query<{ name: string; target: string; redacted_evidence_json: string }>(
				"SELECT name, target, redacted_evidence_json FROM ai_trace_steps WHERE organization_id = ? AND trace_id = (SELECT id FROM ai_traces WHERE organization_id = ? AND trace_ref LIKE 'trace-secret-%')",
				org.id, org.id
			)[0];
			const persistedTraceText = JSON.stringify({ ...storedTrace, ...storedStep });
			expect(persistedTraceText).not.toContain("hunter2secretvalue");
			expect(persistedTraceText).not.toContain("sk_test_12345678901234567890");
			expect(persistedTraceText).not.toContain("sk_live_12345678901234567890");
			expect(persistedTraceText).not.toContain("supersecret123456");
			expect(persistedTraceText).toContain("[REDACTED]");

			const detail = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/ai/traces/${createdBody.trace.id}`, { session: ownerSession }), test.env, test.ctx as never);
			const detailBody = await detail.json() as { trace: { steps: Array<{ stepType: string }> } };
			expect(detailBody.trace.steps).toHaveLength(4);

			const cross = await handlePlatformRequest(apiRequest(`/api/orgs/${otherOrg.id}/ai/traces/${createdBody.trace.id}`, { session: otherSession }), test.env, test.ctx as never);
			expect(cross.status).toBe(404);
		} finally {
			test.cleanup();
		}
	});
});

describe("Runtime inspection, incidents and forensics", () => {
	it("inspects reported traffic, stays advisory, and opens an incident", async () => {
		const { test, org, otherOrg, ownerSession, viewerSession, otherSession } = await setup();
		try {
			const monitoring = await createMonitoringAsset(test, ownerSession, org.id);