import { inflateRawSync } from "node:zlib";
import { SignedXml } from "xml-crypto";
import { describe, expect, it } from "vitest";
import { handlePlatformRequest } from "../src/platform";
import { APP_ORIGIN, SESSION_COOKIE, apiRequest, createTestEnv, seedMembership, seedOrganization, seedSession, seedUser } from "./helpers/platform";

// Synthetic test-only self-signed IdP key pair. Never use outside tests.
const TEST_IDP_CERT = `-----BEGIN CERTIFICATE-----
MIIDJDCCAgygAwIBAgIUeFTs5wKwhCDQVkm2HDXJTZcptfowDQYJKoZIhvcNAQEL
BQAwIzEhMB8GA1UEAwwYQWdlbnRHdWFyZCBUZXN0IFNBTUwgSWRQMB4XDTI2MTIz
MDA5MjYxMloXDTQ2MDIyODA5MjYxMlowIzEhMB8GA1UEAwwYQWdlbnRHdWFyZCBU
ZXN0IFNBTUwgSWRQMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAo7ZJ
/UUv5Ngyxym/UQMCwkSjFRqufybRPzAl0Zm+v+MEXTvIqaYfQ4VyKKRC9VnCb76R
bvH0nHo/zISiZV7725ukCSjPLe86WLAWbbQixTEU5kIaWTwy//ATWyTO3rV6rhJX
pAwKb/55jglfBrzHhMIfdwHK61RKQu6OGzBQCTUf51bJacns0zf6/ZinUvxN1YCM
Y2t8I2MHDRN0m0jQtxsNP7976+axh/217/YkzAyPoUCprrskFIL78LGxPa62M6b8
4xKAPkZYL1RxoxehArLCiKctWHUlkEgH/0vg10x66liR6L6fbYfI1RqY1BbeUWhz
an8rNyfg0cMui0uWgQIDAQABo1AwTjAdBgNVHQ4EFgQU5pW3mFU2LH9pVTN66Fu9
asV1WfgwHwYDVR0jBBgwFoAU5pW3mFU2LH9pVTN66Fu9asV1WfgwDAYDVR0TAQH/
BAIwADANBgkqhkiG9w0BAQsFAAOCAQEAP3yRbB1wOIfI47uMIBwQ7Q98Fni1J3ay
QpQzGWTLQmmUtcmlkLaAufbzRAU4XqM2gGhoJK4aRzhpTYOMfVMrtmEWdc7AdFYV
7iD8nUW+A8/Z2q2KC1nUUv3SvrzQ4CjiOJgL8ElDd9hEBTfp8+ku0bS/wznBkzcH
oh4H/BL9BT1+/jQGwRBbXBvObJJZJRgWChjwOufZhU1KPMFGmFUEpC2QuQ7k1Tpl
LYnYL/LhXCF+P/ufyr3/Yk7DTYvmeyC0C4h/ZKtPN2DEMYIspL2oAWWKguQJr92u
yLS/rCT4zcCZ2LSwNu5Lojf3yPVek/ur1gbyebcxDPMMqnnwI0WWhQ==
-----END CERTIFICATE-----`;

const TEST_IDP_KEY = `-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCjtkn9RS/k2DLH
Kb9RAwLCRKMVGq5/JtE/MCXRmb6/4wRdO8ipph9DhXIopEL1WcJvvpFu8fScej/M
hKJlXvvbm6QJKM8t7zpYsBZttCLFMRTmQhpZPDL/8BNbJM7etXquElekDApv/nmO
CV8GvMeEwh93AcrrVEpC7o4bMFAJNR/nVslpyezTN/r9mKdS/E3VgIxja3wjYwcN
E3SbSNC3Gw0/v3vr5rGH/bXv9iTMDI+hQKmuuyQUgvvwsbE9rrYzpvzjEoA+Rlgv
VHGjF6ECssKIpy1YdSWQSAf/S+DXTHrqWJHovp9th8jVGpjUFt5RaHNqfys3J+DR
wy6LS5aBAgMBAAECggEAJD+ljFW4cBRK0fx1Zwuinb8y2OZqgq7mn/YaOZmwOa6b
dcVZ/e5Rd9LhXwxX4xl3yuRIMWeTgN40qCUqDAYHAC4rGPgXP5V7ts1ueeXr2Puw
I/e4+88vf6n5rzGsOHW4bziSfTlJSljvMzrx9nzwNH4DF4enFYo5Uy6c+notDoyB
Dz394CAwLptOn5a+BS8qfLIAnLBi4RfCLN3a0h+LX7BFMh8qc+zMSRk72zGcaGlJ
haLiHIhBTxhNnM8tImiWEVrzU22CszkaRfaOtzriGbBSxpSOYJAqnNYKfQk6dSi9
DM/XBAsSNc7IAG4K6jS2nxLxqkQ0TyzBhJaifU+MvQKBgQDR3AvldeckymtIMdH7
AZCnMy5hLcbNzW3/22JZdpjNm7VCIoJVzKOFiWvVseAXQGVFPRcD457RTnQwPCvZ
8uMPSdzw0HciWZt1XxXsksuBvJKVpcDR6JBkXRgl5F32VI8c73ddV2QmpScLxkID
WhdH9cm+uq9xclWjU1pjzbol7wKBgQDHtNRIWZt3xJH3AEECF/5Cjf0u0FyfNVOD
RoIzt/1zaRktWrtUm0whUq09OY/FSMvmAsXaPDAjSx53f7mDyIQNn/C9wQ1CiRes
lNjooz4t6BHgllikNRV6a8m7RjWslMind0qivil54O92xPYguAQNwuKPjA3HgU4S
xuWSKgv6jwKBgFeVBSX7Yb7593IG0MJ3sb4F3ypRZ3HGdUzdaxs5IqZUgH4cVtal
8+ysIGPru0EY7+rIhw1pdoOVwWnMAuUPt/FOezXJWp7sVLPUPhsgXGxFnct0hJdV
/sTUEVrnBsviGGQUEHXVHgf+zt/cGvq5I5Q1oL/Hu6aV9+WUyNl0J2bjAoGAD0m3
ioZZkXSZ2/fIAjoF++BUxnWq8YEqkH0gUIdAPsqH4+HzP0nYLSDgJDS43dhxy3zg
2pEK+liwz2MWt5DtEwHwcwZJVpOaHVsTs9NzWh5O6At6Y6+wojuIKO76Auks5y0J
qKW4FR10F3qCgQS1QrxtjaGiGGi8qlFRl7viSN8CgYAAzzk3Kl95IBpdboIj9Xzd
wppihBY8lbWOxQZpMuH9JcmffP1dXy8/fjTMhX226ObLDq7i3XW1PF0nB+uTDL9R
/cNwTaMlrEBnbrEkklX4OQ3qc/BavERIc0D54tlrigf328hkzLT+AdRPBXvm01Pn
BocHCVvhQeSUU8EK6NgV5A==
-----END PRIVATE KEY-----`;

const IDP_ENTITY = "https://idp.example.test/saml";
const IDP_SSO_URL = "https://idp.example.test/sso";
const CALLBACK_URL = `${APP_ORIGIN}/api/auth/saml/callback`;

function spEntity(orgId: string) {
  return `${APP_ORIGIN}/api/auth/saml/metadata/${encodeURIComponent(orgId)}`;
}

function iso(ms: number) {
  return new Date(ms).toISOString();
}

interface ResponseOptions {
  requestId: string;
  assertionId?: string;
  email?: string;
  issuer?: string;
  audience?: string;
  notBefore?: number;
  notOnOrAfter?: number;
  sign?: boolean;
  tamperAfterSigning?: boolean;
}

function buildSamlResponse(options: ResponseOptions): string {
  const now = Date.now();
  const email = options.email ?? "saml.user@example.test";
  const issuer = options.issuer ?? IDP_ENTITY;
  const assertionId = options.assertionId ?? `_assertion_${crypto.randomUUID().replaceAll("-", "")}`;
  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response_${crypto.randomUUID().replaceAll("-", "")}" Version="2.0" IssueInstant="${iso(now)}" Destination="${CALLBACK_URL}" InResponseTo="${options.requestId}">
  <saml:Issuer>${IDP_ENTITY}</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <saml:Assertion ID="${assertionId}" Version="2.0" IssueInstant="${iso(now)}">
    <saml:Issuer>${issuer}</saml:Issuer>
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${email}</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData NotOnOrAfter="${iso(options.notOnOrAfter ?? now + 300_000)}" Recipient="${CALLBACK_URL}" InResponseTo="${options.requestId}"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="${iso(options.notBefore ?? now - 60_000)}" NotOnOrAfter="${iso(options.notOnOrAfter ?? now + 300_000)}">
      <saml:AudienceRestriction><saml:Audience>${options.audience ?? "PLACEHOLDER"}</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AuthnStatement AuthnInstant="${iso(now)}" SessionIndex="_session_${crypto.randomUUID().replaceAll("-", "")}">
      <saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>
    </saml:AuthnStatement>
    <saml:AttributeStatement>
      <saml:Attribute Name="email"><saml:AttributeValue>${email}</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="displayName"><saml:AttributeValue>SAML Test User</saml:AttributeValue></saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>`;
  if (options.sign === false) return xml;
  const signed = new SignedXml({
    privateKey: TEST_IDP_KEY,
    publicCert: TEST_IDP_CERT,
    signatureAlgorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    canonicalizationAlgorithm: "http://www.w3.org/2001/10/xml-exc-c14n#"
  });
  signed.addReference({
    xpath: "//*[local-name(.)='Assertion']",
    digestAlgorithm: "http://www.w3.org/2001/04/xmlenc#sha256",
    transforms: ["http://www.w3.org/2000/09/xmldsig#enveloped-signature", "http://www.w3.org/2001/10/xml-exc-c14n#"]
  });
  signed.computeSignature(xml, { location: { reference: "//*[local-name(.)='Issuer'][parent::*[local-name(.)='Assertion']]", action: "after" } });
  const output = signed.getSignedXml();
  if (options.tamperAfterSigning) return output.replace(`<saml:AttributeValue>${email}</saml:AttributeValue>`, `<saml:AttributeValue>attacker@example.test</saml:AttributeValue>`);
  return output;
}

async function setup() {
  const test = createTestEnv();
  const owner = await seedUser(test.db, { email: "saml-owner@example.test" });
  const admin = await seedUser(test.db, { email: "saml-admin@example.test" });
  const otherOwner = await seedUser(test.db, { email: "saml-other@example.test" });
  const org = seedOrganization(test.db, { name: "SAML Org" });
  const otherOrg = seedOrganization(test.db, { name: "Other SAML Org" });
  seedMembership(test.db, org.id, owner.id, "owner");
  seedMembership(test.db, org.id, admin.id, "admin");
  seedMembership(test.db, otherOrg.id, otherOwner.id, "owner");
  const ownerSession = await seedSession(test.db, { userId: owner.id, organizationId: org.id, token: "saml-owner-session" });
  const adminSession = await seedSession(test.db, { userId: admin.id, organizationId: org.id, token: "saml-admin-session" });
  const otherSession = await seedSession(test.db, { userId: otherOwner.id, organizationId: otherOrg.id, token: "saml-other-session" });
  test.db.execute("UPDATE sessions SET step_up_at = ? WHERE id IN (?, ?, ?)", Math.floor(Date.now() / 1000), ownerSession.sessionId, adminSession.sessionId, otherSession.sessionId);
  return { test, owner, admin, otherOwner, org, otherOrg, ownerSession, adminSession, otherSession };
}

async function startLogin(test: ReturnType<typeof createTestEnv>, orgId: string) {
  const response = await handlePlatformRequest(apiRequest(`/api/auth/saml/start?organizationId=${encodeURIComponent(orgId)}`, { origin: false }), test.env, test.ctx as never);
  expect(response.status).toBe(302);
  const location = new URL(response.headers.get("location") ?? "");
  const relayState = location.searchParams.get("RelayState") ?? "";
  const samlRequest = location.searchParams.get("SAMLRequest") ?? "";
  const xml = inflateRawSync(Buffer.from(samlRequest, "base64")).toString("utf8");
  const requestId = /ID="([^"]+)"/.exec(xml)?.[1] ?? "";
  const setCookie = response.headers.get("set-cookie") ?? "";
  const binding = /__Host-agentguard_saml=([^;]+)/.exec(setCookie)?.[1] ?? "";
  expect(relayState).toBeTruthy();
  expect(requestId).toBeTruthy();
  expect(binding).toBeTruthy();
  return { relayState, requestId, binding, xml };
}

function callbackRequest(binding: string, samlResponseXml: string, relayState: string) {
  const headers = new Headers({ "Content-Type": "application/x-www-form-urlencoded" });
  if (binding) headers.set("Cookie", `__Host-agentguard_saml=${binding}`);
  return new Request(CALLBACK_URL, {
    method: "POST",
    headers,
    body: new URLSearchParams({
      SAMLResponse: Buffer.from(samlResponseXml, "utf8").toString("base64"),
      RelayState: relayState
    }).toString()
  });
}

async function callback(test: ReturnType<typeof createTestEnv>, binding: string, samlResponseXml: string, relayState: string) {
  return handlePlatformRequest(callbackRequest(binding, samlResponseXml, relayState), test.env, test.ctx as never);
}

describe("SAML 2.0 callback request bounds", () => {
  it("rejects an oversized chunked form body before consuming it into memory", async () => {
    const test = createTestEnv();
    try {
      const body = `SAMLResponse=${"A".repeat(600 * 1024)}&RelayState=oversized-state`;
      const request = new Request(CALLBACK_URL, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body
      });
      expect(request.headers.has("content-length")).toBe(false);
      const response = await handlePlatformRequest(request, test.env, test.ctx as never);
      expect(response.status).toBe(413);
    } finally {
      test.cleanup();
    }
  });
});

describe("SAML 2.0 enterprise single sign-on", () => {
  it("configures SAML safely, rejects invalid certificates and URLs, and publishes metadata", async () => {
    const { test, org, otherOrg, ownerSession, adminSession, otherSession } = await setup();
    try {
      const call = (session: { token: string; csrf: string }, orgId: string, method: string, body?: unknown) =>
        handlePlatformRequest(apiRequest(`/api/orgs/${orgId}/saml`, { session, method, body }), test.env, test.ctx as never);
      const validBody = { providerName: "Test IdP", idpEntityId: IDP_ENTITY, ssoUrl: IDP_SSO_URL, idpCertificate: TEST_IDP_CERT, defaultRole: "viewer", autoProvision: true, enabled: true };


      expect((await call(otherSession, org.id, "PUT", validBody)).status).toBe(404);
      expect((await call(ownerSession, org.id, "PUT", { ...validBody, idpCertificate: "" })).status).toBe(400);
      expect((await call(ownerSession, org.id, "PUT", { ...validBody, idpCertificate: TEST_IDP_KEY })).status).toBe(400);
      expect((await call(ownerSession, org.id, "PUT", { ...validBody, idpCertificate: "-----BEGIN CERTIFICATE-----\nnot-a-cert\n-----END CERTIFICATE-----" })).status).toBe(400);
      expect((await call(ownerSession, org.id, "PUT", { ...validBody, ssoUrl: "http://idp.example.test/sso" })).status).toBe(400);
      expect((await call(ownerSession, org.id, "PUT", { ...validBody, idpEntityId: "javascript:alert(1)" })).status).toBe(400);
      expect((await call(ownerSession, org.id, "PUT", { ...validBody, defaultRole: "owner" })).status).toBe(400);
      expect((await call(ownerSession, org.id, "DELETE", {})).status).toBe(400);

      const saved = await call(ownerSession, org.id, "PUT", validBody);
      expect(saved.status).toBe(200);
      const savedBody = await saved.json() as { configured: boolean; config: Record<string, unknown>; callbackPath: string; metadataPath: string | null };
      expect(savedBody.configured).toBe(true);
      expect(savedBody.config).toMatchObject({ providerName: "Test IdP", idpEntityId: IDP_ENTITY, ssoUrl: IDP_SSO_URL, enabled: true, autoProvision: true, defaultRole: "viewer", hasCertificate: true });
      expect(JSON.stringify(savedBody)).not.toContain("BEGIN CERTIFICATE");
      expect(savedBody.config.certificateFingerprintSha256).toMatch(/^[0-9A-F:]+$/i);
      expect((await call(otherSession, otherOrg.id, "GET")).status).toBe(200);

      // Updating without a certificate keeps the current certificate.
      const updated = await call(ownerSession, org.id, "PUT", { ...validBody, idpCertificate: undefined, providerName: "Renamed IdP" });
      expect(updated.status).toBe(200);
      expect(await updated.json()).toMatchObject({ configured: true, config: { providerName: "Renamed IdP", hasCertificate: true } });

      const metadata = await handlePlatformRequest(apiRequest(`/api/auth/saml/metadata/${encodeURIComponent(org.id)}`, { origin: false }), test.env, test.ctx as never);
      expect(metadata.status).toBe(200);
      expect(metadata.headers.get("content-type")).toContain("application/samlmetadata+xml");
      const metadataXml = await metadata.text();
      expect(metadataXml).toContain(spEntity(org.id));
      expect(metadataXml).toContain(CALLBACK_URL);
      expect(metadataXml).not.toContain("PRIVATE KEY");

      // Disabling requires confirmation and prevents login and metadata.
      const disabledWrong = await call(ownerSession, org.id, "PUT", { ...validBody, enabled: false });
      expect(disabledWrong.status).toBe(200);
      expect((await handlePlatformRequest(apiRequest(`/api/auth/saml/metadata/${encodeURIComponent(org.id)}`, { origin: false }), test.env, test.ctx as never)).status).toBe(404);
      expect((await handlePlatformRequest(apiRequest(`/api/auth/saml/start?organizationId=${encodeURIComponent(org.id)}`, { origin: false }), test.env, test.ctx as never)).status).toBe(404);
      expect((await call(ownerSession, org.id, "DELETE", { confirm: true })).status).toBe(200);

      expect(await (await call(ownerSession, org.id, "GET")).json()).toMatchObject({ configured: false });
    } finally {
      test.cleanup();
    }
  });

  it("validates signed assertions, provisions users, prevents replay, and rejects tampered or invalid responses", async () => {
    const { test, org, ownerSession } = await setup();
    try {
      const config = await handlePlatformRequest(apiRequest(`/api/orgs/${org.id}/saml`, {
        session: ownerSession,
        method: "PUT",
        body: { providerName: "Test IdP", idpEntityId: IDP_ENTITY, ssoUrl: IDP_SSO_URL, idpCertificate: TEST_IDP_CERT, defaultRole: "analyst", autoProvision: true, enabled: true }
      }), test.env, test.ctx as never);
      expect(config.status).toBe(200);

      // Successful login.
      const started = await startLogin(test, org.id);
      const assertionId = `_assertion_${crypto.randomUUID().replaceAll("-", "")}`;
      const signed = buildSamlResponse({ requestId: started.requestId, assertionId, email: "first.saml@example.test", audience: spEntity(org.id) });
      const success = await callback(test, started.binding, signed, started.relayState);
      expect(success.status).toBe(302);
      expect(success.headers.get("location")).toBe(`${APP_ORIGIN}/`);
      const cookies = success.headers.getSetCookie().join("; ");
      expect(cookies).toContain(`${SESSION_COOKIE}=`);
      expect(cookies).toContain("HttpOnly");
      expect(cookies).toContain("Secure");
      expect(cookies).toContain("__Host-agentguard_saml=;");
      const user = test.db.query<{ id: string; email: string }>("SELECT id, email FROM users WHERE email = ?", "first.saml@example.test")[0];
      expect(user).toBeTruthy();
      expect(test.db.query<{ issuer: string; subject: string }>("SELECT issuer, subject FROM sso_identities WHERE user_id = ?", user.id)).toEqual([
        { issuer: `saml:${org.id}:${IDP_ENTITY}`, subject: "first.saml@example.test" }
      ]);
      expect(test.db.query<{ protocol: string; issuer: string }>(
        "SELECT sam.protocol, sam.issuer FROM session_auth_methods sam JOIN sessions s ON s.id = sam.session_id WHERE s.user_id = ? AND sam.organization_id = ?",
        user.id, org.id
      )).toEqual([{ protocol: "saml", issuer: `saml:${org.id}:${IDP_ENTITY}` }]);
      expect(test.db.query<{ role: string }>("SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?", org.id, user.id)[0].role).toBe("analyst");
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM audit_logs WHERE organization_id = ? AND event_type = 'sso.login'", org.id)[0].count).toBe(1);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM saml_cache WHERE organization_id = ?", org.id)[0].count).toBeGreaterThan(0);

      // Same login state and assertion cannot be replayed.
      expect((await callback(test, started.binding, signed, started.relayState)).status).toBe(400);

      // Fresh login state with the same assertion ID is rejected as an assertion replay.
      const replayStart = await startLogin(test, org.id);
      const replayed = buildSamlResponse({ requestId: replayStart.requestId, assertionId, email: "first.saml@example.test", audience: spEntity(org.id) });
      expect((await callback(test, replayStart.binding, replayed, replayStart.relayState)).status).toBe(400);

      // Tampered assertion content after signing fails signature verification.
      const tamperStart = await startLogin(test, org.id);
      const tampered = buildSamlResponse({ requestId: tamperStart.requestId, audience: spEntity(org.id), tamperAfterSigning: true });
      expect((await callback(test, tamperStart.binding, tampered, tamperStart.relayState)).status).toBe(400);

      // Unsigned assertion fails because signed assertions are required.
      const unsignedStart = await startLogin(test, org.id);
      const unsigned = buildSamlResponse({ requestId: unsignedStart.requestId, audience: spEntity(org.id), sign: false });
      expect((await callback(test, unsignedStart.binding, unsigned, unsignedStart.relayState)).status).toBe(400);

      // Wrong issuer, audience, and expired conditions are rejected.
      const wrongIssuerStart = await startLogin(test, org.id);
      const wrongIssuer = buildSamlResponse({ requestId: wrongIssuerStart.requestId, audience: spEntity(org.id), issuer: "https://evil-idp.example.test" });
      expect((await callback(test, wrongIssuerStart.binding, wrongIssuer, wrongIssuerStart.relayState)).status).toBe(400);

      const wrongAudienceStart = await startLogin(test, org.id);
      const wrongAudience = buildSamlResponse({ requestId: wrongAudienceStart.requestId, audience: "https://other-sp.example.test" });
      expect((await callback(test, wrongAudienceStart.binding, wrongAudience, wrongAudienceStart.relayState)).status).toBe(400);

      const expiredStart = await startLogin(test, org.id);
      const expired = buildSamlResponse({ requestId: expiredStart.requestId, audience: spEntity(org.id), notBefore: Date.now() - 900_000, notOnOrAfter: Date.now() - 600_000 });
      expect((await callback(test, expiredStart.binding, expired, expiredStart.relayState)).status).toBe(400);

      // Wrong InResponseTo and bad browser binding are rejected.
      const wrongRequestStart = await startLogin(test, org.id);
      const wrongRequest = buildSamlResponse({ requestId: "wrong-request-id", audience: spEntity(org.id) });
      expect((await callback(test, wrongRequestStart.binding, wrongRequest, wrongRequestStart.relayState)).status).toBe(400);
      const bindingStart = await startLogin(test, org.id);
      const bindingResponse = buildSamlResponse({ requestId: bindingStart.requestId, audience: spEntity(org.id) });
      expect((await callback(test, "wrong-cookie-binding", bindingResponse, bindingStart.relayState)).status).toBe(400);
      expect((await callback(test, "", bindingResponse, bindingStart.relayState)).status).toBe(400);
      // The state is still usable after a failed browser-binding attempt, then consumed.
      expect((await callback(test, bindingStart.binding, bindingResponse, bindingStart.relayState)).status).toBe(302);
      expect(test.db.query<{ count: number }>("SELECT COUNT(*) AS count FROM users WHERE email = ?", "saml.user@example.test")[0].count).toBe(1);
    } finally {
      test.cleanup();
    }
  });
});
