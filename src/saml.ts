import { X509Certificate } from "node:crypto";
import { SAML, ValidateInResponseTo, type CacheItem, type CacheProvider, type Profile } from "@node-saml/node-saml";
import type { Env, SessionContext } from "./types";
import { asString, fail, json, nowSeconds, readJsonBody, type JsonRecord } from "./http";
import { configuredIssuer } from "./oidc";
import { recordAuditEvent } from "./audit";
import { constantTimeEqual, sha256 } from "./security";

export const SAML_COOKIE = "__Host-agentguard_saml";
const SAML_STATE_SECONDS = 600;
const SAML_REQUEST_CACHE_MS = 8 * 60 * 60 * 1000;
const MAX_SAML_BODY_BYTES = 512 * 1024;

export interface SamlConfigRow {
  organization_id: string;
  provider_name: string;
  idp_entity_id: string;
  sso_url: string;
  idp_certificate: string;
  enabled: number;
  auto_provision: number;
  default_role: "analyst" | "viewer";
  created_by: string | null;
  created_at: number;
  updated_at: number;
}

export interface SamlIdentity {
  issuer: string;
  subject: string;
  email: string;
  displayName: string;
}

const SAML_COLUMNS = "organization_id, provider_name, idp_entity_id, sso_url, idp_certificate, enabled, auto_provision, default_role, created_by, created_at, updated_at";

export function samlSpEntityId(origin: string, orgId: string): string {
  return `${origin}/api/auth/saml/metadata/${encodeURIComponent(orgId)}`;
}

export function samlCallbackUrl(origin: string): string {
  return `${origin}/api/auth/saml/callback`;
}

export async function loadSamlConfig(env: Env, orgId: string): Promise<SamlConfigRow | null> {
  return env.DB.prepare(`SELECT ${SAML_COLUMNS} FROM organization_saml_configs WHERE organization_id = ?`)
    .bind(orgId).first<SamlConfigRow>();
}

function validEntityId(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 500) return null;
  if (/^urn:[A-Za-z0-9:._-]+$/.test(trimmed)) return trimmed;
  return configuredIssuer(trimmed);
}

function validSamlCertificate(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const normalized = value.trim().replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  if (normalized.length < 64 || normalized.length > 20000) return null;
  if (normalized.includes("PRIVATE KEY")) return null;
  if (!/^-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]{40,}-----END CERTIFICATE-----$/.test(normalized)) return null;
  try {
    const certificate = new X509Certificate(normalized);
    const now = Date.now();
    const validFrom = new Date(certificate.validFrom).getTime();
    const validTo = new Date(certificate.validTo).getTime();
    if (!Number.isFinite(validFrom) || !Number.isFinite(validTo) || validTo <= now || validFrom > now + 300_000) return null;
    return normalized;
  } catch {
    return null;
  }
}

function publicSamlConfig(row: SamlConfigRow | null, origin?: string | null) {
  if (!row) {
    return {
      configured: false,
      config: null,
      callbackPath: "/api/auth/saml/callback",
      metadataPath: null
    };
  }
  return {
    configured: true,
    callbackPath: "/api/auth/saml/callback",
    metadataPath: origin ? `/api/auth/saml/metadata/${encodeURIComponent(row.organization_id)}` : null,
    config: {
      providerName: row.provider_name,
      idpEntityId: row.idp_entity_id,
      ssoUrl: row.sso_url,
      hasCertificate: Boolean(row.idp_certificate),
      certificateFingerprintSha256: new X509Certificate(row.idp_certificate).fingerprint256,
      enabled: row.enabled === 1,
      autoProvision: row.auto_provision === 1,
      defaultRole: row.default_role,
      created_at: row.created_at,
      updated_at: row.updated_at
    }
  };
}

export async function samlStatus(env: Env, orgId: string): Promise<Response> {
  return json(publicSamlConfig(await loadSamlConfig(env, orgId), env.APP_ORIGIN ?? null));
}

export async function configureSaml(request: Request, env: Env, orgId: string, session: SessionContext): Promise<Response> {
  if (session.viaApiKey) return fail("API keys cannot configure SSO", 403);
  const input = await readJsonBody(request);
  if (input instanceof Response) return input;
  const existing = await loadSamlConfig(env, orgId);
  const providerName = asString(input.providerName, 100);
  const idpEntityId = validEntityId(input.idpEntityId);
  const ssoUrl = configuredIssuer(input.ssoUrl);
  const suppliedCertificate = input.idpCertificate;
  const idpCertificate = suppliedCertificate === undefined || suppliedCertificate === null || suppliedCertificate === ""
  	? existing?.idp_certificate ?? null
  	: validSamlCertificate(suppliedCertificate);
  if (!providerName || !idpEntityId || !ssoUrl || !idpCertificate) {
    return fail("A provider name, valid HTTPS IdP entity ID and SSO URL, and a current PEM certificate without a private key are required", 400);
  }
  const enabled = input.enabled === undefined ? true : input.enabled === true;
  const autoProvision = input.autoProvision === undefined ? true : input.autoProvision === true;
  const defaultRole = input.defaultRole === undefined ? "viewer" : input.defaultRole;
  if (defaultRole !== "viewer" && defaultRole !== "analyst") return fail("defaultRole must be viewer or analyst", 400);
  const now = nowSeconds();
	await env.DB.prepare(
		"INSERT INTO organization_saml_configs (organization_id, provider_name, idp_entity_id, sso_url, idp_certificate, enabled, auto_provision, default_role, created_by, created_at, updated_at) " +
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) " +
    "ON CONFLICT(organization_id) DO UPDATE SET provider_name = excluded.provider_name, idp_entity_id = excluded.idp_entity_id, sso_url = excluded.sso_url, idp_certificate = excluded.idp_certificate, " +
    "enabled = excluded.enabled, auto_provision = excluded.auto_provision, default_role = excluded.default_role, updated_at = excluded.updated_at"
  ).bind(orgId, providerName, idpEntityId, ssoUrl, idpCertificate, enabled ? 1 : 0, autoProvision ? 1 : 0, defaultRole, session.user.id, existing?.created_at ?? now, now).run();
  await recordAuditEvent(env, orgId, session.user.id, "sso.saml_configured", { enabled, auto_provision: autoProvision, default_role: defaultRole });
  return json(publicSamlConfig(await loadSamlConfig(env, orgId), env.APP_ORIGIN ?? null));
}

export async function disableSaml(request: Request, env: Env, orgId: string, session: SessionContext): Promise<Response> {
  if (session.viaApiKey) return fail("API keys cannot configure SSO", 403);
  const input = await readJsonBody(request);
  if (input instanceof Response) return input;
  if (input.confirm !== true) return fail("Confirmation is required", 400);
  await env.DB.batch([
    env.DB.prepare("DELETE FROM organization_saml_configs WHERE organization_id = ?").bind(orgId),
    env.DB.prepare("DELETE FROM saml_login_states WHERE organization_id = ?").bind(orgId),
    env.DB.prepare("DELETE FROM saml_cache WHERE organization_id = ?").bind(orgId)
  ]);
  await recordAuditEvent(env, orgId, session.user.id, "sso.saml_disabled");
  return json({ ok: true });
}

class D1SamlCacheProvider implements CacheProvider {
  constructor(private readonly env: Env, private readonly organizationId: string) {}

  async saveAsync(key: string, value: string): Promise<CacheItem | null> {
    const now = Date.now();
    try {
      await this.env.DB.prepare("DELETE FROM saml_cache WHERE organization_id = ? AND expires_at <= ?")
        .bind(this.organizationId, now).run();
      const result = await this.env.DB.prepare(
        "INSERT OR IGNORE INTO saml_cache (organization_id, cache_key, value, created_at, expires_at) VALUES (?, ?, ?, ?, ?)"
      ).bind(this.organizationId, key, value, now, now + SAML_REQUEST_CACHE_MS).run();
      return (result.meta.changes ?? 0) === 1 ? { value, createdAt: now } : null;
    } catch {
      return null;
    }
  }

  async getAsync(key: string): Promise<string | null> {
    const now = Date.now();
    const row = await this.env.DB.prepare(
      "SELECT value FROM saml_cache WHERE organization_id = ? AND cache_key = ? AND expires_at > ?"
    ).bind(this.organizationId, key, now).first<{ value: string }>();
    return row?.value ?? null;
  }

  async removeAsync(key: string | null): Promise<string | null> {
    if (!key) return null;
    const row = await this.env.DB.prepare(
      "DELETE FROM saml_cache WHERE organization_id = ? AND cache_key = ? AND expires_at > ? RETURNING value"
    ).bind(this.organizationId, key, Date.now()).first<{ value: string }>();
    return row?.value ?? null;
  }

  async consumeAsync(key: string): Promise<string | null> {
    return this.removeAsync(key);
  }

  async saveIfAbsentAsync(key: string, value: string, expiresAtMs: number): Promise<boolean> {
    const now = Date.now();
    try {
      const result = await this.env.DB.prepare(
        "INSERT OR IGNORE INTO saml_cache (organization_id, cache_key, value, created_at, expires_at) VALUES (?, ?, ?, ?, ?)"
      ).bind(this.organizationId, key, value, now, Math.max(expiresAtMs, now + 1000)).run();
      return (result.meta.changes ?? 0) === 1;
    } catch {
      return false;
    }
  }
}

function buildSaml(env: Env, config: SamlConfigRow, origin: string): SAML {
  return new SAML({
    callbackUrl: samlCallbackUrl(origin),
    entryPoint: config.sso_url,
    issuer: samlSpEntityId(origin, config.organization_id),
    idpCert: config.idp_certificate,
    idpIssuer: config.idp_entity_id,
    audience: samlSpEntityId(origin, config.organization_id),
    wantAssertionsSigned: true,
    wantAuthnResponseSigned: false,
    validateInResponseTo: ValidateInResponseTo.always,
    rejectReplayedAssertions: true,
    acceptedClockSkewMs: 60_000,
    cacheProvider: new D1SamlCacheProvider(env, config.organization_id),
    identifierFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
  });
}

export async function createSamlAuthorizationRequest(env: Env, config: SamlConfigRow, origin: string): Promise<{ url: string; relayState: string; binding: string } | null> {
  try {
    const saml = buildSaml(env, config, origin);
    const relayState = crypto.randomUUID().replaceAll("-", "") + crypto.randomUUID().replaceAll("-", "");
    const url = await saml.getAuthorizeUrlAsync(relayState, {});
    if (!url) return null;
    const binding = crypto.randomUUID().replaceAll("-", "") + crypto.randomUUID().replaceAll("-", "");
    return { url, relayState, binding };
  } catch {
    return null;
  }
}

export async function consumeSamlLoginState(env: Env, relayState: string, browserBinding: string, now = nowSeconds()): Promise<string | null> {
	const digest = await sha256(relayState);
	const row = await env.DB.prepare(
		"SELECT id, organization_id, browser_hash, expires_at FROM saml_login_states WHERE relay_state_hash = ?"
	).bind(digest).first<{ id: string; organization_id: string; browser_hash: string; expires_at: number }>();
	if (!row || row.expires_at <= now) return null;
	const suppliedHash = await sha256(browserBinding);
	if (!constantTimeEqual(new TextEncoder().encode(suppliedHash), new TextEncoder().encode(row.browser_hash))) return null;
	const deleted = await env.DB.prepare("DELETE FROM saml_login_states WHERE id = ? AND expires_at > ?").bind(row.id, now).run();
	return (deleted.meta.changes ?? 0) === 1 ? row.organization_id : null;
}

export async function validateSamlResponse(
  env: Env,
  config: SamlConfigRow,
  origin: string,
  samlResponse: string,
  relayState: string
): Promise<SamlIdentity | null> {
  try {
    const saml = buildSaml(env, config, origin);
    const result = await saml.validatePostResponseAsync({ SAMLResponse: samlResponse, RelayState: relayState });
    const profile = result.profile;
    if (!profile || result.loggedOut) return null;
    const values = profile as unknown as Record<string, unknown>;
    const rawSubject = profile.nameID ?? values.nameID;
    const subject = typeof rawSubject === "string" ? rawSubject.trim() : "";
    if (!subject || subject.length > 255) return null;
    const emailCandidate = [profile.email, profile.mail, values.email, values.mail, values["urn:oid:0.9.2342.19200300.100.1.3"]]
      .find(value => typeof value === "string" && value.trim().length > 0) as string | undefined;
    if (!emailCandidate) return null;
    const email = emailCandidate.trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return null;
    const displayCandidate = [profile.displayName, profile.cn, profile.name, values.displayName, values.cn, values.name]
      .find(value => typeof value === "string" && value.trim().length > 0) as string | undefined;
    const displayName = (displayCandidate?.trim() || email.split("@")[0] || "SAML User").slice(0, 100) || "SAML User";
    return { issuer: `saml:${config.organization_id}:${config.idp_entity_id}`, subject, email, displayName };
  } catch {
    return null;
  }
}

export function samlMetadataXml(env: Env, config: SamlConfigRow, origin: string): string | null {
	try {
		const saml = buildSaml(env, config, origin);
		return saml.generateServiceProviderMetadata(null, null);
	} catch {
		return null;
	}
}

export function samlMaxBodyBytes(): number {
  return MAX_SAML_BODY_BYTES;
}

export function samlStateSeconds(): number {
  return SAML_STATE_SECONDS;
}

export type { Profile };
