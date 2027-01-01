import { expect, test } from "@playwright/test";
import { randomBytes, randomUUID } from "node:crypto";
import { resolve } from "node:path";

const server = "http://localhost:18082";
const username = "admin";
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
  page.on("pageerror", error => errors.push(error.message));
  page.on("response", response => {
    if (response.status() >= 400) {
      errors.push(response.status() + " " + new URL(response.url()).pathname);
    }
  });
  page.on("console", message => {
    if (message.type() === "error") errors.push(message.text());
  });
  return () => expect(errors).toEqual([]);
}

async function capture(page, name) {
  await page.screenshot({
    path: resolve(screenshots, name + ".png"),
    animations: "disabled",
    mask: [
      page.getByTestId("clientSecret"), page.getByTestId("signingCertificate"),
      page.locator('[name="config.signingCertificate"]'),
    ],
    maskColor: "#e5e7eb",
  });
}

async function addMapper(page, type, name, fields) {
  await page.getByText("Add mapper", { exact: true }).click();
  await page.locator("#identityProviderMapper").click();
  await page.getByText(type, { exact: true }).click();
  // Keycloak loads the user profile asynchronously and autofocuses this input.
  // Fill it first so it cannot take focus while we enter the SAML attribute.
  if ("attribute.name" in fields) {
    const userAttribute = page.locator("#customValue");
    await userAttribute.fill("firstName");
    await expect(userAttribute).toHaveValue("firstName");
  }
  await page.locator("#kc-name").fill(name);
  for (const [key, value] of Object.entries(fields)) {
    const field = page.getByTestId(key);
    await field.fill(value);
    await expect(field).toHaveValue(value);
  }
  await page.getByTestId("new-mapper-save-button").click();
  await expect(page).toHaveURL(/\/mappers\/[0-9a-f-]{36}$/);
  await page.getByRole("link", { name: "Cancel" }).click();
  await expect(page.getByRole("row").filter({ hasText: type })).toContainText(name);
}

const providerLabels = { "saml-spid": "SAML-SPID", spid: "SPID (deprecated)" };

for (const providerId of Object.keys(providerLabels)) {
  test(providerId + " creation, settings, mappers and login theme", async ({ page, request }) => {
    await checkProvider(page, request, providerId);
  });
}

async function checkProvider(page, request, providerId) {
  const native = providerId === "saml-spid";
  // RHBK 24 assigns the factory ID as the alias in the generic creation form.
  const alias = providerId;
  const screenshot = name => capture(page, native ? name : "legacy-" + name);
  test.setTimeout(90_000);
  if (!password) throw new Error("Run via tests/integration/run.sh --console");
  const checkErrors = monitorBrowser(page);
  const realm = "spid-ui-" + randomUUID().slice(0, 8);
  const realmUrl = server + "/realms/" + realm;
  const resource = "/admin/realms/" + realm;
  const instances = resource + "/identity-provider/instances";
  const headers = await adminHeaders(request);
  const demo = await request.get("/admin/realms/spid/identity-provider/instances/spidtestidp", { headers });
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
    const providersUrl = "/admin/master/console/#/" + realm + "/identity-providers";
    await page.goto(providersUrl);
    await page.locator("#username").fill(username);
    await page.locator("#password").fill(password);
    await page.locator("#kc-login").click();
    const card = page.getByTestId(providerId + "-card");
    await expect(card).toHaveText(providerLabels[providerId]);
    if (native) await screenshot("provider-cards");
    await card.click();

    const field = key => page.getByTestId(key);
    const properties = {
      // The generic console requires both OAuth fields even for SAML extensions.
      clientId: "unused", clientSecret: "unused",
      ...(native ? {} : {
        entityId: realmUrl,
        idpEntityId: config.idpEntityId,
        singleSignOnServiceUrl: config.singleSignOnServiceUrl,
        singleLogoutServiceUrl: config.singleLogoutServiceUrl,
        signingCertificate: config.signingCertificate,
        attributeConsumingServiceName: "it|Accesso",
      }),
      organizationNames: "it|Demo",
      organizationDisplayNames: "it|Demo",
      organizationUrls: "it|https://example.test",
      otherContactIpaCode: "test",
      otherContactCompany: "Demo",
      otherContactEmail: "spid@example.test",
    };
    for (const [key, value] of Object.entries(properties)) await field(key).fill(value);
    await field("clientId").scrollIntoViewIfNeeded();
    await screenshot("create-provider");
    const [createdProvider] = await Promise.all([
      page.waitForResponse(r => r.request().method() === "POST" && new URL(r.url()).pathname === instances),
      field("createProvider").click(),
    ]);
    expect(createdProvider.status()).toBe(201);
    await expect(page).toHaveURL(new RegExp("/" + providerId + "/" + alias + "/settings$"));
    const readProvider = async () => {
      const result = await request.get(instances + "/" + alias, { headers: await adminHeaders(request) });
      expect(result.status()).toBe(200);
      const provider = await result.json();
      expect(provider.providerId).toBe(providerId);
      return provider;
    };
    const initial = await readProvider();
    expect(initial.alias).toBe(alias);
    expect(initial.internalId).toBeTruthy();
    expect(initial.enabled).toBe(true);
    await page.reload();
    await expect(field("idp-details-save")).toBeVisible();
    await expect(field("organizationNames")).toHaveValue("it|Demo");
    await field("organizationNames").fill("it|Servizi digitali");
    await field("billingIdPaese").fill("IT");
    if (native) {
      await expect(field("alias")).toHaveValue(alias);
      await field("serviceProviderEntityId").fill(realmUrl);
      await field("identityProviderEntityId").fill(config.idpEntityId);
      await field("sso-service-url").fill(config.singleSignOnServiceUrl);
      await field("attributeConsumingServiceName").fill("it|Accesso");
      await field("classref-field").fill(level3);
      await page.locator("#wantAuthnRequestsSigned").press("Space");
    } else {
      await expect(field("singleSignOnServiceUrl")).toHaveValue(config.singleSignOnServiceUrl);
      await field("clientId").fill("unused");
      await field("clientSecret").fill("unused");
    }
    const [saved] = await Promise.all([
      page.waitForResponse(r =>
        r.request().method() === "PUT" && new URL(r.url()).pathname === instances + "/" + alias),
      field("idp-details-save").click(),
    ]);
    expect(saved.status()).toBe(204);
    const stored = await readProvider();
    expect(stored.internalId).toBe(initial.internalId);
    expect(stored.alias).toBe(alias);
    const settings = stored.config;
    expect(settings.organizationNames).toBe("it|Servizi digitali");
    expect(settings.entityId).toBe(realmUrl);
    expect(settings.billingIdPaese).toBe("IT");
    expect(settings.attributeConsumingServiceName).toBe("it|Accesso");
    expect(settings.idpEntityId).toBe(config.idpEntityId);
    expect(settings.singleSignOnServiceUrl).toBe(config.singleSignOnServiceUrl);
    await page.reload();
    await expect(field("organizationNames")).toHaveValue("it|Servizi digitali");
    await expect(field("billingIdPaese")).toHaveValue("IT");
    if (native) {
      expect(JSON.parse(settings.authnContextClassRefs)).toEqual([level3]);
      expect(settings.wantAuthnRequestsSigned).toBe("true");
      await expect(field("classref-field")).toHaveValue(level3);
      await expect(page.locator("#wantAuthnRequestsSigned")).toBeChecked();
      await field("identityProviderEntityId").scrollIntoViewIfNeeded();
      await screenshot("native-saml");
    } else {
      expect(settings.signingCertificate.replace(/\s/g, "") === config.signingCertificate).toBe(true);
    }
    await field("organizationNames").scrollIntoViewIfNeeded();
    await screenshot("provider-settings");
    await page.getByText("Mappers", { exact: true }).click();
    await addMapper(page, "SPID Attribute Importer", "First name", { "attribute.name": "name" });
    await addMapper(page, "SPID Username Template Importer", "Username", { template: "${ATTRIBUTE.fiscalNumber}" });
    await page.reload();
    await expect(page.getByText("SPID Username Template Importer", { exact: true })).toBeVisible();
    await expect(page.getByText("SPID Attribute Importer", { exact: true })).toBeVisible();
    await screenshot("mappers");
    const result = await request.get(instances + "/" + alias + "/mappers", { headers: await adminHeaders(request) });
    expect(result.status()).toBe(200);
    const mappings = Object.fromEntries((await result.json()).map(m => [m.identityProviderMapper, m.config]));
    expect(mappings["spid-user-attribute-idp-mapper"]).toMatchObject({
      "attribute.name": "name", "user.attribute": "firstName",
    });
    expect(mappings["spid-saml-username-idp-mapper"].template).toBe("${ATTRIBUTE.fiscalNumber}");

    if (native) {
      await page.goto(providersUrl);
      await page.locator('button[data-testid="addProviderDropdown"], [data-testid="addProviderDropdown"] button').first().click();
      for (const [id, label] of Object.entries(providerLabels)) {
        const option = page.getByTestId(id);
        await expect(option).toBeVisible();
        await expect(option).toHaveText(label);
        await option.hover();
      }
      await screenshot("provider-menu");
    }

    // The 24 theme uses a fixed list of SPID aliases. Check both provider IDs in one realm.
    const logos = ["spidtestidp", "infocamereid", "intesigroupid", "infocertid", "sielteid"];
    const loginHeaders = await adminHeaders(request);
    for (const id of logos) {
      const added = await request.post(instances, {
        headers: loginHeaders,
        data: { alias: id, providerId: id === "spidtestidp" ? "spid" : "saml-spid", enabled: true, config },
      });
      expect(added.status()).toBe(201);
    }
    const params = new URLSearchParams({
      client_id: "spid-ui", redirect_uri: server + "/callback", response_type: "code",
      scope: "openid", ui_locales: "it", code_challenge_method: "S256",
      code_challenge: randomBytes(32).toString("base64url"),
    });
    await page.goto(realmUrl + "/protocol/openid-connect/auth?" + params);
    const button = page.locator("a.button-spid");
    await expect(button).toHaveText("Entra con SPID");
    await button.click();
    await expect(page.locator("input[type=password]")).toHaveCount(0);
    for (const id of logos) {
      const link = page.locator("#" + id + " a");
      await expect(link).toBeVisible();
      await expect.poll(async () => new URL(await link.getAttribute("href"), server).pathname)
        .toBe("/realms/" + realm + "/broker/" + id + "/login");
      await expect.poll(() => link.locator("img").evaluate(node => node.naturalWidth)).toBeGreaterThan(0);
    }
    await screenshot("login");
    checkErrors();
  } finally {
    const deleted = await request.delete(resource, { headers: await adminHeaders(request) });
    expect(deleted.status()).toBe(204);
  }
}
