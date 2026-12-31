import { describe, expect, it } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { createTestEnv, seedOrganization, seedUser, seedMembership, seedSession } from "./helpers/platform";

async function signStripe(secret: string, payload: string): Promise<string> {
	const timestamp = Math.floor(Date.now() / 1000);
	const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
	const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${timestamp}.${payload}`));
	const hex = Array.from(new Uint8Array(signature)).map((b) => b.toString(16).padStart(2, "0")).join("");
	return `t=${timestamp},v1=${hex}`;
}

describe("stripe billing webhook", () => {
	it("verifies signatures, activates contracts, and is idempotent on replay", async () => {
		const test = createTestEnv();
		const org = seedOrganization(test.db, { name: "Stripe Org" });
		test.env.STRIPE_WEBHOOK_SECRET = "whsec_test";
		test.env.STRIPE_PRICE_ENTERPRISE_STANDARD = "price_standard_123";
		const now = Math.floor(Date.now() / 1000);
		const payload = JSON.stringify({
			id: "evt_stripe_001",
			type: "checkout.session.completed",
			data: {
				object: {
					status: "complete",
					amount_total: 100000,
					metadata: { organization_id: org.id, plan_code: "enterprise_standard", contract_reference: "ENT-STRIPE-001" },
					items: { data: [{ price: { id: "price_standard_123" } }] }
				}
			}
		});

		try {
			const signature = await signStripe("whsec_test", payload);
			const first = await handlePlatformRequest(new Request("https://agentguard.test/api/billing/stripe/webhook", {
				method: "POST",
				headers: { "stripe-signature": signature, "Content-Type": "application/json" },
				body: payload
			}), test.env, test.ctx as never);
			expect(first.status).toBe(200);
			expect(await first.json()).toMatchObject({ received: true });
			expect(test.db.query<{ status: string }>("SELECT status FROM organization_contracts WHERE organization_id = ?", org.id)[0].status).toBe("active");

			const replay = await handlePlatformRequest(new Request("https://agentguard.test/api/billing/stripe/webhook", {
				method: "POST",
				headers: { "stripe-signature": signature, "Content-Type": "application/json" },
				body: payload
			}), test.env, test.ctx as never);
			expect(replay.status).toBe(200);
			expect(await replay.json()).toMatchObject({ received: true, duplicate: true });
		} finally {
			test.cleanup();
		}
	});

	it("accepts any matching v1 signature and does not treat database failures as duplicates", async () => {
		const test = createTestEnv();
		const org = seedOrganization(test.db, { name: "Stripe Retry Org" });
		test.env.STRIPE_WEBHOOK_SECRET = "whsec_test";
		try {
			const payload = JSON.stringify({
				id: "evt_stripe_retry",
				type: "checkout.session.completed",
				data: { object: { metadata: { organization_id: org.id, plan_code: "enterprise_pilot" } } }
			});
			const signature = await signStripe("whsec_test", payload);
			const multi = signature.replace("v1=", "v1=deadbeef,v1=");
			const steadyDb = test.db;
			let failInsert = true;
			const wrappedDb = {
				prepare(sql: string) {
					if (failInsert && sql.includes("INSERT INTO billing_webhook_events")) {
						return { bind: () => ({ run: async () => { throw new Error("simulated database outage"); } }) };
					}
					return steadyDb.prepare(sql);
				},
				batch: (statements: unknown[]) => steadyDb.batch(statements as never)
			} as unknown as D1Database;
			const response = await handlePlatformRequest(new Request("https://agentguard.test/api/billing/stripe/webhook", {
				method: "POST",
				headers: { "stripe-signature": multi, "Content-Type": "application/json" },
				body: payload
			}), { ...test.env, DB: wrappedDb }, test.ctx as never);
			expect(response.status).toBe(503);
			expect(steadyDb.query("SELECT COUNT(*) AS count FROM billing_webhook_events WHERE event_id = 'evt_stripe_retry'")[0].count).toBe(0);
			expect(steadyDb.query("SELECT COUNT(*) AS count FROM organization_contracts WHERE organization_id = ?", org.id)[0].count).toBe(0);

			failInsert = false;
			const accepted = await handlePlatformRequest(new Request("https://agentguard.test/api/billing/stripe/webhook", {
				method: "POST",
				headers: { "stripe-signature": multi, "Content-Type": "application/json" },
				body: payload
			}), test.env, test.ctx as never);
			expect(accepted.status).toBe(200);
			expect(test.db.query<{ status: string }>("SELECT status FROM organization_contracts WHERE organization_id = ?", org.id)[0].status).toBe("active");
		} finally {
			test.cleanup();
		}
	});

	it("rejects invalid signatures", async () => {
		const test = createTestEnv();
		test.env.STRIPE_WEBHOOK_SECRET = "whsec_test";
		try {
			const payload = JSON.stringify({ id: "evt_bad", type: "invoice.paid", data: { object: {} } });
			const response = await handlePlatformRequest(new Request("https://agentguard.test/api/billing/stripe/webhook", {
				method: "POST",
				headers: { "stripe-signature": "t=1,v1=deadbeef", "Content-Type": "application/json" },
				body: payload
			}), test.env, test.ctx as never);
			expect(response.status).toBe(400);
		} finally {
			test.cleanup();
		}
	});
});