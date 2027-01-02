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
					payment_status: "paid",
					amount_total: 100000,
					metadata: { organization_id: org.id, plan_code: "enterprise_plus", contract_reference: "ENT-STRIPE-001" },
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
		test.env.STRIPE_PRICE_ENTERPRISE_PILOT = "price_pilot_123";
		try {
			const payload = JSON.stringify({
				id: "evt_stripe_retry",
				type: "checkout.session.completed",
				data: { object: { payment_status: "paid", metadata: { organization_id: org.id, plan_code: "enterprise_pilot" }, items: { data: [{ price: { id: "price_pilot_123" } }] } } }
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

	it("retries an event after side-effect failure without losing or prematurely acknowledging it", async () => {
		const test = createTestEnv();
		const org = seedOrganization(test.db, { name: "Stripe Recovery Org" });
		test.env.STRIPE_WEBHOOK_SECRET = "whsec_test";
		test.env.STRIPE_PRICE_ENTERPRISE_STANDARD = "price_standard_recovery";
		const eventId = "evt_stripe_partial_failure";
		const payload = JSON.stringify({
			id: eventId,
			type: "checkout.session.completed",
			data: { object: {
				payment_status: "paid",
				metadata: { organization_id: org.id, plan_code: "enterprise_plus" },
				items: { data: [{ price: { id: "price_standard_recovery" } }] }
			} }
		});
		try {
			const signature = await signStripe("whsec_test", payload);
			const steadyDb = test.db;
			let failContractInsert = true;
			const wrappedDb = {
				prepare(sql: string) {
					if (failContractInsert && sql.includes("INSERT INTO organization_contracts")) {
						return { bind: (..._args: unknown[]) => ({ run: async () => {
							failContractInsert = false;
							throw new Error("simulated contract write failure");
						} }) };
					}
					return steadyDb.prepare(sql);
				},
				batch: (statements: unknown[]) => steadyDb.batch(statements as never)
			} as unknown as D1Database;
			const makeRequest = () => new Request("https://agentguard.test/api/billing/stripe/webhook", {
				method: "POST", headers: { "stripe-signature": signature, "Content-Type": "application/json" }, body: payload
			});

			const interrupted = await handlePlatformRequest(makeRequest(), { ...test.env, DB: wrappedDb }, test.ctx as never);
			expect(interrupted.status).toBe(503);
			expect(steadyDb.query<{ status: string }>("SELECT status FROM billing_webhook_events WHERE event_id = ?", eventId)[0].status).toBe("processing");
			expect(steadyDb.query("SELECT COUNT(*) AS count FROM organization_contracts WHERE organization_id = ?", org.id)[0].count).toBe(0);

			// A concurrent delivery cannot take the active lease.
			const tooSoon = await handlePlatformRequest(makeRequest(), test.env, test.ctx as never);
			expect(tooSoon.status).toBe(503);

			// After the lease timeout, Stripe's retry can recover the incomplete event.
			steadyDb.execute("UPDATE billing_webhook_events SET received_at = ? WHERE event_id = ?", Math.floor(Date.now() / 1000) - 61, eventId);
			const recovered = await handlePlatformRequest(makeRequest(), test.env, test.ctx as never);
			expect(recovered.status).toBe(200);
			expect(steadyDb.query<{ status: string }>("SELECT status FROM billing_webhook_events WHERE event_id = ?", eventId)[0].status).toBe("processed");
			expect(steadyDb.query<{ plan_code: string }>("SELECT plan_code FROM organization_contracts WHERE organization_id = ?", org.id)[0].plan_code).toBe("enterprise_standard");
			const replay = await handlePlatformRequest(makeRequest(), test.env, test.ctx as never);
			expect(await replay.json()).toMatchObject({ received: true, duplicate: true });
		} finally {
			test.cleanup();
		}
	});

	it("does not activate an unpaid checkout or trust plan metadata without a configured price", async () => {
		const test = createTestEnv();
		const org = seedOrganization(test.db, { name: "Stripe Unpaid Org" });
		test.env.STRIPE_WEBHOOK_SECRET = "whsec_test";
		test.env.STRIPE_PRICE_ENTERPRISE_STANDARD = "price_standard_configured";
		try {
			const payload = JSON.stringify({
				id: "evt_stripe_unpaid",
				type: "checkout.session.completed",
				data: { object: {
					payment_status: "unpaid",
					metadata: { organization_id: org.id, plan_code: "enterprise_plus" },
					items: { data: [{ price: { id: "price_unknown" } }] }
				} }
			});
			const response = await handlePlatformRequest(new Request("https://agentguard.test/api/billing/stripe/webhook", {
				method: "POST", headers: { "stripe-signature": await signStripe("whsec_test", payload), "Content-Type": "application/json" }, body: payload
			}), test.env, test.ctx as never);
			expect(response.status).toBe(200);
			expect(test.db.query("SELECT COUNT(*) AS count FROM organization_contracts WHERE organization_id = ?", org.id)[0].count).toBe(0);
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