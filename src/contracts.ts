import type { Env, SessionContext } from "./types";
import { asString, fail, json, nowSeconds, readJsonBody, type JsonRecord } from "./http";
import { validEmail } from "./security";
import { recordAuditEvent } from "./audit";

export type UsageMetric = "seats" | "assets" | "assessments" | "monitoring_observations";
export type MeteredMetric = "assessments" | "monitoring_observations";

export const ENTERPRISE_PLAN_CATALOG = [
  {
    code: "enterprise_pilot",
    name: "Enterprise Pilot",
    description: "Time-bounded enterprise pilot with a small monitored asset and seat allowance.",
    defaults: { seatLimit: 25, assetLimit: 25, assessmentMonthlyLimit: 1000, observationMonthlyLimit: 50000 }
  },
  {
    code: "enterprise_standard",
    name: "Enterprise Standard",
    description: "Standard enterprise deployment with organization SSO, SCIM, SIEM, and monitoring.",
    defaults: { seatLimit: 100, assetLimit: 250, assessmentMonthlyLimit: 10000, observationMonthlyLimit: 1000000 }
  },
  {
    code: "enterprise_plus",
    name: "Enterprise Plus",
    description: "Higher-volume enterprise deployment for large security and platform teams.",
    defaults: { seatLimit: 1000, assetLimit: 2500, assessmentMonthlyLimit: 100000, observationMonthlyLimit: 10000000 }
  }
] as const;

export type EnterprisePlanCode = typeof ENTERPRISE_PLAN_CATALOG[number]["code"];

export interface OrganizationContractRow {
  organization_id: string;
  contract_reference: string;
  plan_code: EnterprisePlanCode;
  status: "active" | "suspended" | "expired";
  seat_limit: number;
  asset_limit: number;
  assessment_monthly_limit: number;
  observation_monthly_limit: number;
  billing_contact_email: string | null;
  billing_notes: string;
  effective_from: number;
  effective_until: number | null;
  created_by: string | null;
  created_at: number;
  updated_at: number;
}

const CONTRACT_COLUMNS = "organization_id, contract_reference, plan_code, status, seat_limit, asset_limit, assessment_monthly_limit, observation_monthly_limit, billing_contact_email, billing_notes, effective_from, effective_until, created_by, created_at, updated_at";

export function utcMonthStart(now = nowSeconds()): number {
  const date = new Date(now * 1000);
  return Math.floor(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), 1) / 1000);
}

export function planDefaults(planCode: string) {
  return ENTERPRISE_PLAN_CATALOG.find(plan => plan.code === planCode)?.defaults ?? null;
}

export async function loadContract(env: Env, orgId: string): Promise<OrganizationContractRow | null> {
  return env.DB.prepare(`SELECT ${CONTRACT_COLUMNS} FROM organization_contracts WHERE organization_id = ?`)
    .bind(orgId).first<OrganizationContractRow>();
}

export function publicContract(row: OrganizationContractRow | null) {
  if (!row) {
    return {
      configured: false,
      contract: null,
      payment: {
        processorConnected: false,
        mode: "external_invoice",
        note: "No payment processor is connected. Contracts and invoices are administered externally."
      }
    };
  }
  const plan = ENTERPRISE_PLAN_CATALOG.find(item => item.code === row.plan_code);
  return {
    configured: true,
    contract: {
      organization_id: row.organization_id,
      contractReference: row.contract_reference,
      planCode: row.plan_code,
      planName: plan?.name ?? row.plan_code,
      status: row.status,
      limits: {
        seats: row.seat_limit,
        assets: row.asset_limit,
        assessmentsMonthly: row.assessment_monthly_limit,
        monitoringObservationsMonthly: row.observation_monthly_limit
      },
      billingContactEmail: row.billing_contact_email,
      billingNotes: row.billing_notes,
      effectiveFrom: row.effective_from,
      effectiveUntil: row.effective_until,
      createdBy: row.created_by,
      createdAt: row.created_at,
      updatedAt: row.updated_at
    },
    payment: {
      processorConnected: false,
      mode: "external_invoice",
      note: "No payment processor is connected. Contracts and invoices are administered externally."
    }
  };
}

function metricLimit(row: OrganizationContractRow | null, metric: UsageMetric): number | null {
  if (!row) return null;
  if (metric === "seats") return row.seat_limit;
  if (metric === "assets") return row.asset_limit;
  if (metric === "assessments") return row.assessment_monthly_limit;
  return row.observation_monthly_limit;
}

async function liveUsage(env: Env, orgId: string, now: number) {
  const periodStart = utcMonthStart(now);
  const periodEnd = utcMonthStart(periodStart + 32 * 86400);
  const row = await env.DB.prepare(
    "SELECT " +
    "(SELECT COUNT(*) FROM organization_members WHERE organization_id = ?) AS seats, " +
    "((SELECT COUNT(*) FROM monitoring_assets WHERE organization_id = ?) + " +
    "(SELECT COUNT(*) FROM ai_assets a WHERE a.organization_id = ? AND NOT EXISTS (" +
      "SELECT 1 FROM monitoring_assets m WHERE m.organization_id = a.organization_id AND a.fingerprint = 'monitoring-asset:' || m.id" +
    "))) AS assets, " +
    "(SELECT COALESCE(SUM(quantity), 0) FROM organization_usage_events WHERE organization_id = ? AND metric = 'assessments' AND period_start = ?) AS assessments, " +
    "(SELECT COALESCE(SUM(quantity), 0) FROM organization_usage_events WHERE organization_id = ? AND metric = 'monitoring_observations' AND period_start = ?) AS monitoring_observations"
  ).bind(orgId, orgId, orgId, orgId, periodStart, orgId, periodStart).first<{
    seats: number;
    assets: number;
    assessments: number;
    monitoring_observations: number;
  }>();
  return {
    periodStart,
    periodEnd,
    values: {
      seats: Number(row?.seats ?? 0),
      assets: Number(row?.assets ?? 0),
      assessments: Number(row?.assessments ?? 0),
      monitoring_observations: Number(row?.monitoring_observations ?? 0)
    } as Record<UsageMetric, number>
  };
}

function metricState(used: number, limit: number | null) {
  return {
    used,
    limit,
    remaining: limit === null ? null : Math.max(0, limit - used),
    overLimit: limit !== null && used >= limit
  };
}

export async function usageSummary(env: Env, orgId: string, now = nowSeconds()) {
  const contract = await loadContract(env, orgId);
  const usage = await liveUsage(env, orgId, now);
  return {
    organizationId: orgId,
    periodStart: usage.periodStart,
    periodEnd: usage.periodEnd,
    contract: publicContract(contract).contract,
    status: contract?.status ?? "unmanaged",
    metrics: {
      seats: metricState(usage.values.seats, metricLimit(contract, "seats")),
      assets: metricState(usage.values.assets, metricLimit(contract, "assets")),
      assessments: metricState(usage.values.assessments, metricLimit(contract, "assessments")),
      monitoringObservations: metricState(usage.values.monitoring_observations, metricLimit(contract, "monitoring_observations"))
    },
    payment: publicContract(contract).payment
  };
}

function contractBlocked(contract: OrganizationContractRow, now: number): boolean {
  return contract.status !== "active" || now < contract.effective_from || (contract.effective_until !== null && now > contract.effective_until);
}

/** Returns an API response when a contract blocks or exhausts an entitlement. */
export async function entitlementError(env: Env, orgId: string, metric: UsageMetric, quantity = 1, now = nowSeconds()): Promise<Response | null> {
  const contract = await loadContract(env, orgId);
  if (!contract) return null;
  if (contractBlocked(contract, now)) return fail("The organization enterprise contract is not active", 403);
  const usage = await liveUsage(env, orgId, now);
  const limit = metricLimit(contract, metric);
  if (limit !== null && usage.values[metric] + quantity > limit) {
    const label = metric === "monitoring_observations" ? "monitoring observations" : metric;
    return fail(`Enterprise plan limit reached for ${label}`, 402);
  }
  return null;
}

export type UsageReservation = { ok: true; id: string } | { ok: false; status: number; error: string };

/** Records immutable metered usage. Database triggers enforce contract status and limits atomically. */
export async function recordUsage(env: Env, orgId: string, metric: MeteredMetric, sourceId: string, now = nowSeconds()): Promise<UsageReservation> {
  const id = crypto.randomUUID();
  try {
    await env.DB.prepare(
      "INSERT INTO organization_usage_events (id, organization_id, metric, quantity, source_id, period_start, occurred_at) VALUES (?, ?, ?, 1, ?, ?, ?)"
    ).bind(id, orgId, metric, sourceId.slice(0, 100), utcMonthStart(now), now).run();
    return { ok: true, id };
  } catch (error) {
    const message = error instanceof Error ? error.message : "";
    if (message.includes("contract_not_active")) return { ok: false, status: 403, error: "The organization enterprise contract is not active" };
    if (message.includes("entitlement_limit_exceeded")) return { ok: false, status: 402, error: "Enterprise plan limit reached" };
    throw error;
  }
}

export async function releaseUsage(env: Env, reservationId: string): Promise<void> {
  await env.DB.prepare("DELETE FROM organization_usage_events WHERE id = ?").bind(reservationId).run();
}

export async function contractSummary(env: Env, orgId: string, now = nowSeconds()): Promise<Response> {
  const contract = await loadContract(env, orgId);
  const usage = await usageSummary(env, orgId, now);
  return json({
    ...publicContract(contract),
    usage,
    planCatalog: ENTERPRISE_PLAN_CATALOG
  });
}

export async function configureContract(request: Request, env: Env, orgId: string, session: SessionContext): Promise<Response> {
  if (session.viaApiKey) return fail("API keys cannot manage enterprise contracts", 403);
  const input = await readJsonBody(request);
  if (input instanceof Response) return input;
  const contractReference = asString(input.contractReference, 100);
  if (!contractReference) return fail("contractReference of 1 to 100 characters is required", 400);
  const planCode = input.planCode;
  const defaults = typeof planCode === "string" ? planDefaults(planCode) : null;
  if (!defaults || !ENTERPRISE_PLAN_CATALOG.some(plan => plan.code === planCode)) {
    return fail("planCode must be enterprise_pilot, enterprise_standard, or enterprise_plus", 400);
  }
  const status = input.status === undefined ? "active" : input.status;
  if (status !== "active" && status !== "suspended" && status !== "expired") return fail("status must be active, suspended, or expired", 400);
  const limitInputs = {
    seatLimit: input.seatLimit === undefined ? defaults.seatLimit : input.seatLimit,
    assetLimit: input.assetLimit === undefined ? defaults.assetLimit : input.assetLimit,
    assessmentMonthlyLimit: input.assessmentMonthlyLimit === undefined ? defaults.assessmentMonthlyLimit : input.assessmentMonthlyLimit,
    observationMonthlyLimit: input.observationMonthlyLimit === undefined ? defaults.observationMonthlyLimit : input.observationMonthlyLimit
  };
  const limits = limitInputs as Record<string, unknown>;
  for (const key of Object.keys(limits)) {
    const value = limits[key];
    const max = key === "seatLimit" || key === "assetLimit" ? 1_000_000 : 1_000_000_000;
    if (typeof value !== "number" || !Number.isInteger(value) || value < 1 || value > max) {
      return fail(`${key} must be an integer from 1 to ${max}`, 400);
    }
  }
  const now = nowSeconds();
  const effectiveFrom = input.effectiveFrom === undefined ? now : input.effectiveFrom;
  if (typeof effectiveFrom !== "number" || !Number.isInteger(effectiveFrom) || effectiveFrom < 0 || effectiveFrom > 4_102_444_800) {
    return fail("effectiveFrom must be a valid Unix timestamp", 400);
  }
  const effectiveUntil = input.effectiveUntil === undefined || input.effectiveUntil === null ? null : input.effectiveUntil;
  if (effectiveUntil !== null && (typeof effectiveUntil !== "number" || !Number.isInteger(effectiveUntil) || effectiveUntil <= effectiveFrom || effectiveUntil > 4_102_444_800)) {
    return fail("effectiveUntil must be null or a Unix timestamp after effectiveFrom", 400);
  }
  const billingContactEmail = input.billingContactEmail === undefined || input.billingContactEmail === null || input.billingContactEmail === ""
    ? null
    : validEmail(input.billingContactEmail) ? input.billingContactEmail.trim().toLowerCase() : undefined;
  if (billingContactEmail === undefined) return fail("billingContactEmail is invalid", 400);
  const billingNotes = input.billingNotes === undefined
    ? ""
    : typeof input.billingNotes === "string" && input.billingNotes.length <= 1000
      ? input.billingNotes.trim()
      : null;
  if (billingNotes === null) return fail("billingNotes must be 1000 characters or fewer", 400);

  const existing = await loadContract(env, orgId);
  await env.DB.prepare(
    "INSERT INTO organization_contracts (organization_id, contract_reference, plan_code, status, seat_limit, asset_limit, assessment_monthly_limit, observation_monthly_limit, billing_contact_email, billing_notes, effective_from, effective_until, created_by, created_at, updated_at) " +
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) " +
    "ON CONFLICT(organization_id) DO UPDATE SET contract_reference = excluded.contract_reference, plan_code = excluded.plan_code, status = excluded.status, " +
    "seat_limit = excluded.seat_limit, asset_limit = excluded.asset_limit, assessment_monthly_limit = excluded.assessment_monthly_limit, observation_monthly_limit = excluded.observation_monthly_limit, " +
    "billing_contact_email = excluded.billing_contact_email, billing_notes = excluded.billing_notes, effective_from = excluded.effective_from, effective_until = excluded.effective_until, updated_at = excluded.updated_at"
  ).bind(
    orgId, contractReference, planCode, status,
    limitInputs.seatLimit, limitInputs.assetLimit, limitInputs.assessmentMonthlyLimit, limitInputs.observationMonthlyLimit,
    billingContactEmail, billingNotes, effectiveFrom, effectiveUntil, session.user.id, existing?.created_at ?? now, now
  ).run();
  await recordAuditEvent(env, orgId, session.user.id, existing ? "contract.updated" : "contract.created", {
    plan_code: planCode,
    status,
    seat_limit: limitInputs.seatLimit,
    asset_limit: limitInputs.assetLimit,
    assessment_monthly_limit: limitInputs.assessmentMonthlyLimit,
    observation_monthly_limit: limitInputs.observationMonthlyLimit
  });
  return json({ ok: true, ...publicContract(await loadContract(env, orgId)), usage: await usageSummary(env, orgId, now) });
}

export async function removeContract(request: Request, env: Env, orgId: string, session: SessionContext): Promise<Response> {
  if (session.viaApiKey) return fail("API keys cannot manage enterprise contracts", 403);
  const input = await readJsonBody(request);
  if (input instanceof Response) return input;
  if (input.confirm !== true) return fail("Confirmation is required", 400);
  const result = await env.DB.prepare("DELETE FROM organization_contracts WHERE organization_id = ?").bind(orgId).run();
  if ((result.meta.changes ?? 0) !== 1) return fail("Enterprise contract not found", 404);
  await recordAuditEvent(env, orgId, session.user.id, "contract.removed");
  return json({ ok: true, configured: false });
}

export async function usageStatus(env: Env, orgId: string): Promise<Response> {
  return json(await usageSummary(env, orgId));
}

export interface ContractExpirationSummary {
  expired: number;
  failed: number;
}

// Scheduled, evidence-based contract expiration. Only contracts still marked
// "active" whose effective_until has passed are transitioned to "expired". The
// transition is guarded by an atomic status/date predicate so repeated or
// concurrent scheduled runs are idempotent, and every transition is recorded as
// a consistent audit + SIEM outbox event through recordAuditEvent.
export async function runScheduledContractExpiry(env: Env, now: number = nowSeconds()): Promise<ContractExpirationSummary> {
  const summary: ContractExpirationSummary = { expired: 0, failed: 0 };
  const candidates = await env.DB.prepare(
    "SELECT organization_id, contract_reference, plan_code, effective_until FROM organization_contracts " +
    "WHERE status = 'active' AND effective_until IS NOT NULL AND effective_until <= ? " +
    "ORDER BY effective_until ASC, organization_id ASC"
  ).bind(now).all<{ organization_id: string; contract_reference: string; plan_code: EnterprisePlanCode; effective_until: number }>();
  for (const candidate of candidates.results) {
    try {
      const updated = await env.DB.prepare(
        "UPDATE organization_contracts SET status = 'expired', updated_at = ? " +
        "WHERE organization_id = ? AND status = 'active' AND effective_until IS NOT NULL AND effective_until <= ?"
      ).bind(now, candidate.organization_id, now).run();
      if ((updated.meta.changes ?? 0) !== 1) continue;
      await recordAuditEvent(env, candidate.organization_id, null, "contract.expired", {
        contract_reference: candidate.contract_reference,
        plan_code: candidate.plan_code,
        effective_until: candidate.effective_until
      }, { createdAt: now });
      summary.expired += 1;
    } catch (error) {
      summary.failed += 1;
      console.error("contract_expiry_failed", candidate.organization_id, error instanceof Error ? error.message : error);
    }
  }
  return summary;
}
