import { afterAll, expect, test } from "vitest";
import { chromium, type Browser, type Page } from "playwright";
import https from "node:https";
import { inflateRawSync } from "node:zlib";
import { SignedXml } from "xml-crypto";
import { startE2eServer, type E2eServer } from "./server";

const PASSWORD = "known-password-123456";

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

function iso(ms: number) {
  return new Date(ms).toISOString();
}

function buildResponse(options: { requestId: string; audience: string; callbackUrl: string; idpEntityId: string }) {
  const now = Date.now();
  const email = "saml.browser@example.test";
  const assertionId = `_assertion_${crypto.randomUUID().replaceAll("-", "")}`;
  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response_${crypto.randomUUID().replaceAll("-", "")}" Version="2.0" IssueInstant="${iso(now)}" Destination="${options.callbackUrl}" InResponseTo="${options.requestId}">
  <saml:Issuer>${options.idpEntityId}</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <saml:Assertion ID="${assertionId}" Version="2.0" IssueInstant="${iso(now)}">
    <saml:Issuer>${options.idpEntityId}</saml:Issuer>
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${email}</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData NotOnOrAfter="${iso(now + 300_000)}" Recipient="${options.callbackUrl}" InResponseTo="${options.requestId}"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="${iso(now - 60_000)}" NotOnOrAfter="${iso(now + 300_000)}">
      <saml:AudienceRestriction><saml:Audience>${options.audience}</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AuthnStatement AuthnInstant="${iso(now)}" SessionIndex="_session_${crypto.randomUUID().replaceAll("-", "")}">
      <saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>
    </saml:AuthnStatement>
    <saml:AttributeStatement>
      <saml:Attribute Name="email"><saml:AttributeValue>${email}</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="displayName"><saml:AttributeValue>SAML Browser User</saml:AttributeValue></saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>`;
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
  return signed.getSignedXml();
}

let browser: Browser | null = null;
try {
  browser = await chromium.launch({ headless: true, args: ["--no-sandbox", "--disable-gpu", "--ignore-certificate-errors"] });
} catch (error) {
  throw new Error(`Browser E2E tests require Chromium (${error instanceof Error ? error.message : "unknown error"}).`);
}

afterAll(async () => {
  await browser?.close();
});

test("browser flow: SAML 2.0 login through a local test IdP", async () => {
  const server = await startE2eServer();
  const context = await browser!.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  const pageErrors: string[] = [];
  page.on("pageerror", error => pageErrors.push(error.message));

  let idpServer: https.Server | null = null;
  try {
    const appOrigin = server.origin;
    const idpPortPromise = new Promise<number>((resolve, reject) => {
      idpServer = https.createServer({ key: TEST_IDP_KEY, cert: TEST_IDP_CERT }, (req, res) => {
        try {
          const url = new URL(req.url ?? "/", `https://${req.headers.host}`);
          if (url.pathname !== "/sso") {
            res.statusCode = 404;
            res.end("not found");
            return;
          }
          const samlRequest = url.searchParams.get("SAMLRequest") ?? "";
          const relayState = url.searchParams.get("RelayState") ?? "";
          const xml = inflateRawSync(Buffer.from(samlRequest, "base64")).toString("utf8");
          const requestId = /ID="([^"]+)"/.exec(xml)?.[1] ?? "";
          const audience = /<saml:Issuer[^>]*>([^<]+)<\/saml:Issuer>/.exec(xml)?.[1] ?? "";
          const idpEntityId = `https://saml-idp.lvh.me:${(idpServer!.address() as { port: number }).port}/saml`;
          const callbackUrl = `${appOrigin}/api/auth/saml/callback`;
          const signedXml = buildResponse({ requestId, audience, callbackUrl, idpEntityId });
          const b64 = Buffer.from(signedXml).toString("base64");
          const html = `<!doctype html><html><body><form method="POST" action="${callbackUrl}"><input type="hidden" name="SAMLResponse" value="${b64}"/><input type="hidden" name="RelayState" value="${relayState}"/></form><script>document.forms[0].submit();</script></body></html>`;
          res.setHeader("Content-Type", "text/html; charset=utf-8");
          res.end(html);
        } catch (error) {
          res.statusCode = 500;
          res.end(String(error));
        }
      });
      idpServer!.listen(0, () => {
        const address = idpServer!.address();
        if (!address || typeof address === "string") reject(new Error("IdP did not bind"));
        else resolve((address as { port: number }).port);
      });
      idpServer!.on("error", reject);
    });
    const idpPort = await idpPortPromise;
    const idpOrigin = `https://saml-idp.lvh.me:${idpPort}`;
    const idpEntityId = `${idpOrigin}/saml`;
    const ssoUrl = `${idpOrigin}/sso`;

    await page.goto(`${appOrigin}/`);
    await page.locator("#auth-mode").click();
    await page.locator("#auth-form [name=name]").fill("SAML Browser Owner");
    await page.locator("#auth-form [name=email]").fill("saml-browser-owner@example.test");
    await page.locator("#auth-form [name=password]").fill(PASSWORD);
    await page.locator("#auth-form [name=organizationName]").fill("SAML Browser Org");
    await page.locator("#auth-submit").click();
    await page.waitForFunction(() => document.querySelector("#auth-message")?.textContent?.includes("account has been created"));
    await page.locator("#auth-form [name=password]").fill(PASSWORD);
    await page.locator("#auth-submit").click();
    await page.locator("#app-view").waitFor({ state: "visible" });

    await page.locator("#saml-form [name=providerName]").fill("Browser IdP");
    await page.locator("#saml-form [name=idpEntityId]").fill(idpEntityId);
    await page.locator("#saml-form [name=ssoUrl]").fill(ssoUrl);
    await page.locator("#saml-form [name=idpCertificate]").fill(TEST_IDP_CERT);
    await page.locator("#saml-form [name=defaultRole]").selectOption("analyst");
    await page.locator("#saml-form button[type=submit]").click();
    await page.waitForFunction(() => document.querySelector("#saml-message")?.textContent?.includes("SAML settings saved."));

    const organizationId = server.test.db.query<{ id: string }>("SELECT id FROM organizations WHERE name = 'SAML Browser Org'")[0].id;

    // Start SAML login in a fresh browser context.
    const loginContext = await browser!.newContext({ ignoreHTTPSErrors: true });
    const loginPage = await loginContext.newPage();
    const loginErrors: string[] = [];
    loginPage.on("pageerror", error => loginErrors.push(error.message));
    await loginPage.goto(`${appOrigin}/`);
    await loginPage.locator("#sso-org-id").fill(organizationId);
    await loginPage.locator("#saml-login-button").click();
    await loginPage.locator("#app-view").waitFor({ state: "visible", timeout: 30_000 });
    await loginPage.waitForFunction(() => (document.body.textContent ?? "").includes("SAML Browser User"), { timeout: 30_000 });
    expect(loginErrors).toEqual([]);
    await loginContext.close();

    expect(pageErrors).toEqual([]);
  } finally {
    if (idpServer) {
      idpServer.closeAllConnections?.();
      await new Promise<void>(resolve => idpServer!.close(() => resolve()));
    }
    await context.close();
    await server.close();
  }
});