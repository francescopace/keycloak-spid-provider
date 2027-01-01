import { expect, test } from "@playwright/test";
import { randomBytes, randomUUID } from "node:crypto";
import { resolve } from "node:path";

const server = "http://localhost:18082";
const username = "spid-test";
const alias = "spidtestidp";
const level2 = "https://www.spid.gov.it/SpidL2";
const level3 = "https://www.spid.gov.it/SpidL3";
const password = process.env.SPID_TEST_PASSWORD;
const screenshots = resolve(import.meta.dirname, "../../../target/console");

test.use({
  baseURL: server,
  channel: "chrome",
  locale: "en-US",
  actionTimeout: 15_000,
  navigationTimeout: 30_000,
  viewport: { width: 1440, height: 1000 },
});

async function adminHeaders(request) {
  const response = await request.post("/realms/master/protocol/openid-connect/token", {
    form: { client_id: "admin-cli", grant_type: "password", username, password },
    maxRedirects: 0,
  });
  expect(response.status()).toBe(200);
  return { Authorization: "Bearer " + (await response.json()).access_token };
}

function monitorBrowser(page) {
  const errors = [];
  let upstreamWarnings = 0;
  page.on("pageerror", error => errors.push(error.message));
  page.on("response", response => {
    if (response.status() >= 400) {
      errors.push(response.status() + " " + new URL(response.url()).pathname);
    }
  });
  page.on("console", message => {
    if (message.type() !== "error") return;
    // RHBK 26.6.10 renders the read-only mapper ID and name without labels.
    // Limit this exception to those two PatternFly messages per edit form.
    if (message.text() === "Text input: Text input requires either an id or aria-label to be specified" &&
        message.location().url.includes("/admin/keycloak.v2/assets/") &&
        /\/mappers\/[0-9a-f-]{36}$/.test(page.url()) && upstreamWarnings < 4) {
      upstreamWarnings++;
      return;
    }
    errors.push(message.text());
  });
  return () => {
    if (upstreamWarnings) console.warn("RHBK mapper ID/name accessibility diagnostics:", upstreamWarnings);
    expect(errors).toEqual([]);
  };
}

async function capture(page, name) {
  await page.screenshot({
    path: resolve(screenshots, name + ".png"),
    animations: "disabled",
    mask: [page.getByTestId("config.clientSecret"), page.getByTestId("signingCertificate")],
    maskColor: "#e5e7eb",
  });
}

async function addMapper(page, type, name, fields) {
  await page.getByText("Add mapper", { exact: true }).click();
  await page.getByRole("button", { name: "Mapper type" }).click();
  await page.getByText(type, { exact: true }).click();
  await page.getByTestId("name").fill(name);
  for (const [key, value] of Object.entries(fields)) {
    const field = page.getByTestId(key);
    // The SPID username mapper should already propose the stable fiscal number.
    if (key === "template") await expect(field).toHaveValue(value);
    else await field.fill(value);
  }
  if ("attribute.name" in fields) await page.locator("#customValue").fill("firstName");
  await page.getByTestId("new-mapper-save-button").click();
  await expect(page).toHaveURL(/\/mappers\/[0-9a-f-]{36}$/);
  await page.getByRole("link", { name: "Cancel" }).click();
  await expect(page.getByRole("row").filter({ hasText: type })).toContainText(name);
}

test("SPID provider, mappers and login theme on Red Hat build of Keycloak", async ({ page, request }) => {
  test.setTimeout(90_000);
  if (!password) throw new Error("Run via tests/integration/run.sh with SPID_TEST_PASSWORD set");
  const checkErrors = monitorBrowser(page);
  const realm = "spid-ui-" + randomUUID().slice(0, 8);
  const realmUrl = server + "/realms/" + realm;
  const resource = "/admin/realms/" + realm;
  const instances = resource + "/identity-provider/instances";
  const headers = await adminHeaders(request);
  const demo = await request.get("/admin/realms/spid/identity-provider/instances/" + alias, { headers });
  expect(demo.status()).toBe(200);
  const { config } = await demo.json();
  const created = await request.post("/admin/realms", {
    headers,
    data: {
      realm, enabled: true, displayName: "Servizi digitali", loginTheme: "keycloak-spid-only",
      internationalizationEnabled: true, supportedLocales: ["it", "en"], defaultLocale: "it",
      clients: [{ clientId: "spid-ui", publicClient: true, redirectUris: [server + "/callback"] }],
    },
  });
  expect(created.status()).toBe(201);
  try {
    await page.goto("/admin/master/console/#/" + realm + "/identity-providers");
    await page.locator("#username").fill(username);
    await page.locator("#password").fill(password);
    await page.locator("#kc-login").click();
    await page.getByTestId("spid-card").click();

    const field = key => page.getByTestId(key);
    const properties = {
      alias, displayName: "SPID SAML Check",
      // The generic console requires both OAuth fields even for SAML extensions.
      "config.clientId": "unused", "config.clientSecret": "unused",
      entityId: realmUrl,
      idpEntityId: config.idpEntityId,
      singleSignOnServiceUrl: config.singleSignOnServiceUrl,
      singleLogoutServiceUrl: config.singleLogoutServiceUrl,
      signingCertificate: config.signingCertificate,
      attributeConsumingServiceName: "it|Accesso",
      organizationNames: "it|Demo",
      organizationDisplayNames: "it|Demo",
      organizationUrls: "it|https://example.test",
      otherContactIpaCode: "test",
      otherContactCompany: "Demo",
      otherContactEmail: "spid@example.test",
    };
    for (const [key, value] of Object.entries(properties)) await field(key).fill(value);
    await field("alias").scrollIntoViewIfNeeded();
    await capture(page, "create-provider");
    await field("createProvider").click();
    await expect(page).toHaveURL(new RegExp("/spid/" + alias + "/settings$"));
    // Let the details page load the persisted representation independently
    // of the create form's in-memory state before making edits.
    await page.reload();
    await expect(field("idp-details-save")).toBeVisible();
    await expect(field("organizationNames")).toHaveValue("it|Demo");
    await field("organizationNames").fill("it|Servizi digitali");
    await field("billingIdPaese").fill("IT");
    // The generic console renders an existing JSON array as one text field.
    // Editing it sends a JSON string. The provider must persist the SAML array.
    await expect(field("authnContextClassRefs")).toHaveValue(level2);
    await field("authnContextClassRefs").fill(level3);
    await expect(field("organizationNames")).toHaveValue("it|Servizi digitali");
    const saved = page.waitForResponse(r =>
      r.request().method() === "PUT" && new URL(r.url()).pathname === instances + "/" + alias);
    await field("idp-details-save").click();
    const response = await saved;
    expect(response.status()).toBe(204);
    const stored = await request.get(instances + "/" + alias, { headers: await adminHeaders(request) });
    expect(stored.status()).toBe(200);
    const settings = (await stored.json()).config;
    expect(settings.organizationNames).toBe("it|Servizi digitali");
    expect(settings.nameIDPolicyFormat).toBe("urn:oasis:names:tc:SAML:2.0:nameid-format:transient");
    expect(settings.principalType).toBe("ATTRIBUTE");
    expect(settings.principalAttribute).toBe("fiscalNumber");
    expect(JSON.parse(settings.authnContextClassRefs)).toEqual([level3]);
    await page.reload();
    await expect(field("organizationNames")).toHaveValue("it|Servizi digitali");
    await expect(field("billingIdPaese")).toHaveValue("IT");
    await expect(field("authnContextClassRefs")).toHaveValue(level3);
    await expect(field("principalAttribute")).toHaveValue("fiscalNumber");
    for (const flag of ["validateSignature", "wantAssertionsSigned", "wantAuthnRequestsSigned", "signSpMetadata"]) {
      await expect(field(flag)).toBeChecked();
    }
    await field("organizationNames").scrollIntoViewIfNeeded();
    await capture(page, "provider-settings");
    await page.getByText("Mappers", { exact: true }).click();
    await addMapper(page, "SPID Attribute Importer", "First name", { "attribute.name": "name" });
    await addMapper(page, "SPID Username Template Importer", "Username", { template: "${ATTRIBUTE.fiscalNumber}" });
    await page.reload();
    await expect(page.getByText("SPID Username Template Importer", { exact: true })).toBeVisible();
    await expect(page.getByText("SPID Attribute Importer", { exact: true })).toBeVisible();
    await capture(page, "mappers");
    const result = await request.get(instances + "/" + alias + "/mappers", { headers: await adminHeaders(request) });
    expect(result.status()).toBe(200);
    const mappings = Object.fromEntries((await result.json()).map(m => [m.identityProviderMapper, m.config]));
    expect(mappings["spid-user-attribute-idp-mapper"]).toMatchObject({
      "attribute.name": "name", "user.attribute": "firstName",
    });
    expect(mappings["spid-saml-username-idp-mapper"].template).toBe("${ATTRIBUTE.fiscalNumber}");

    const params = new URLSearchParams({
      client_id: "spid-ui", redirect_uri: server + "/callback", response_type: "code",
      scope: "openid", ui_locales: "it", code_challenge_method: "S256",
      code_challenge: randomBytes(32).toString("base64url"),
    });
    await page.goto(realmUrl + "/protocol/openid-connect/auth?" + params);
    await expect(page.locator("summary.button-spid")).toHaveText("Entra con SPID");
    await page.locator("summary.button-spid").click();
    const login = page.locator("#social-" + alias);
    await expect(login).toBeVisible();
    expect(new URL(await login.getAttribute("href"), server).pathname).toBe("/realms/" + realm + "/broker/" + alias + "/login");
    await expect(page.locator("#spid-providers a")).toHaveCount(1);
    await expect(page.locator("input[type=password]")).toHaveCount(0);
    await expect.poll(() => page.locator("img").evaluateAll(images =>
      images.length > 0 && images.every(image => image.naturalWidth > 0))).toBe(true);
    await capture(page, "login");
    checkErrors();
  } finally {
    const deleted = await request.delete(resource, { headers: await adminHeaders(request) });
    expect(deleted.status()).toBe(204);
  }
});
