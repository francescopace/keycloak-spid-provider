import { expect, test } from "@playwright/test";
import { randomBytes, randomUUID } from "node:crypto";
import { resolve } from "node:path";

const server = "http://localhost:18082";
const username = "spid-test";
const alias = "spidtestidp";
const level2 = "https://www.spid.gov.it/SpidL2";
const level3 = "https://www.spid.gov.it/SpidL3";
const password = process.env.SPID_TEST_PASSWORD;
const metadata = process.env.SPID_TEST_METADATA;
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
    mask: [
      page.getByTestId("config.clientSecret"), page.getByTestId("signingCertificate"),
      page.locator('[name="config.signingCertificate"], #spidIdpMetadata'),
    ],
    maskColor: "#e5e7eb",
  });
}

async function addMapper(page, type, name, fields) {
  await page.getByText("Add mapper", { exact: true }).click();
  await page.getByRole("button", { name: "Mapper type" }).click();
  await page.getByText(type, { exact: true }).click();
  // Keycloak loads the user profile asynchronously and autofocuses this input.
  // Fill it first so it cannot take focus while we enter the SAML attribute.
  if ("attribute.name" in fields) {
    const userAttribute = page.locator("#customValue");
    await userAttribute.fill("firstName");
    await expect(userAttribute).toHaveValue("firstName");
  }
  await page.getByTestId("name").fill(name);
  for (const [key, value] of Object.entries(fields)) {
    const field = page.getByTestId(key);
    // The SPID username mapper should already propose the stable fiscal number.
    if (key !== "template") await field.fill(value);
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
  const screenshot = name => capture(page, native ? name : "legacy-" + name);
  test.setTimeout(90_000);
  if (!password || !metadata) throw new Error("Run via tests/integration/run.sh --console");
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
    const providersUrl = "/admin/master/console/#/" + realm + "/identity-providers";
    await page.goto(providersUrl);
    await page.locator("#username").fill(username);
    await page.locator("#password").fill(password);
    await page.locator("#kc-login").click();
    const card = page.getByTestId(providerId + "-card");
    await expect(card.getByText(providerLabels[providerId], { exact: true })).toBeVisible();
    if (native) await screenshot("provider-cards");
    await card.click();

    const field = key => page.getByTestId(key);
    const properties = {
      alias, displayName: "SPID SAML Check",
      // The generic console requires both OAuth fields even for SAML extensions.
      "config.clientId": "unused", "config.clientSecret": "unused",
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
    if (native) {
      await page.locator('input[type="file"]').setInputFiles(metadata);
      await expect(page.locator("#spidIdpMetadata")).toHaveValue(/EntityDescriptor/);
    }
    await field("alias").scrollIntoViewIfNeeded();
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
    expect(initial.enabled).toBe(!native);
    expect(initial.config.idpEntityId).toBe(config.idpEntityId);
    expect(initial.config.singleSignOnServiceUrl).toBe(config.singleSignOnServiceUrl);
    expect(initial.config.signingCertificate.replace(/\s/g, "") === config.signingCertificate).toBe(true);
    if (native) {
      for (const key of ["spidIdpMetadata", "clientId", "clientSecret"]) {
        expect(initial.config).not.toHaveProperty(key);
      }
    }
    await page.reload();
    await expect(field("idp-details-save")).toBeVisible();
    await expect(field("organizationNames")).toHaveValue("it|Demo");
    await field("organizationNames").fill("it|Servizi digitali");
    await field("billingIdPaese").fill("IT");
    const level = native ? page.locator('[name="config.authnContextClassRefs.0.value"]') : field("authnContextClassRefs");
    if (native) {
      await expect(field("config.clientId")).toHaveCount(0);
      await expect(field("config.clientSecret")).toHaveCount(0);
      await expect(field("identityProviderEntityId")).toHaveValue(config.idpEntityId);
      await page.locator('[name="config.entityId"]').fill(realmUrl);
      await page.locator('[name="config.attributeConsumingServiceName"]').fill("it|Accesso");
    }
    await expect(level).toHaveValue(level2);
    await level.fill(level3);
    const save = async action => {
      const [response] = await Promise.all([
        page.waitForResponse(r =>
          r.request().method() === "PUT" && new URL(r.url()).pathname === instances + "/" + alias),
        action(),
      ]);
      expect(response.status()).toBe(204);
    };
    await save(() => field("idp-details-save").click());
    const stored = await readProvider();
    expect(stored.internalId).toBe(initial.internalId);
    const settings = stored.config;
    expect(settings.organizationNames).toBe("it|Servizi digitali");
    expect(settings.entityId).toBe(realmUrl);
    expect(settings.attributeConsumingServiceName).toBe("it|Accesso");
    expect(settings.nameIDPolicyFormat).toBe("urn:oasis:names:tc:SAML:2.0:nameid-format:transient");
    expect(settings.principalType).toBe("ATTRIBUTE");
    expect(settings.principalAttribute).toBe("fiscalNumber");
    expect(JSON.parse(settings.authnContextClassRefs)).toEqual([level3]);
    expect(settings.signingCertificate === initial.config.signingCertificate).toBe(true);
    await page.reload();
    await expect(field("organizationNames")).toHaveValue("it|Servizi digitali");
    await expect(field("billingIdPaese")).toHaveValue("IT");
    await expect(level).toHaveValue(level3);
    const principal = native ? page.locator('[name="config.principalAttribute"]') : field("principalAttribute");
    await expect(principal).toHaveValue("fiscalNumber");
    for (const flag of ["validateSignature", "wantAssertionsSigned", "wantAuthnRequestsSigned", "signSpMetadata"]) {
      expect(settings[flag]).toBe("true");
      await expect(native ? page.locator('[name="config.' + flag + '"]') : field(flag)).toBeChecked();
    }
    if (native) {
      await field("identityProviderEntityId").scrollIntoViewIfNeeded();
      await screenshot("native-saml");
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
      await page.getByText("Settings", { exact: true }).click();
      await expect(field("organizationNames")).toBeVisible();
      const enabled = page.getByRole("checkbox", { name: "Enabled", exact: true });
      await expect(enabled).not.toBeChecked();
      await save(() => enabled.press("Space"));
      expect((await readProvider()).enabled).toBe(true);

      await page.goto(providersUrl);
      await page.getByRole("button", { name: "Add provider", exact: true }).click();
      for (const [id, label] of Object.entries(providerLabels)) {
        const option = page.getByTestId(id);
        await expect(option).toBeVisible();
        await expect(option).toHaveText(label);
        await option.hover();
      }
      await screenshot("provider-menu");
    }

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
    await screenshot("login");

    const logos = ["infocamereid", "intesigroupid", "infocertid", "sielteid"];
    const loginHeaders = await adminHeaders(request);
    for (const id of logos) {
      const added = await request.post(instances, {
        headers: loginHeaders,
        data: { alias: id, providerId: native ? "spid" : "saml-spid", enabled: true, config: settings },
      });
      expect(added.status()).toBe(201);
    }
    await page.goto(realmUrl + "/protocol/openid-connect/auth?" + params);
    await page.locator("summary.button-spid").click();
    await expect(page.locator("#spid-providers a")).toHaveCount(1 + logos.length);
    for (const id of logos) {
      const image = page.locator("#social-" + id + " img");
      await expect(image).toBeVisible();
      await expect.poll(() => image.evaluate(node => node.naturalWidth)).toBeGreaterThan(0);
    }
    await screenshot("provider-logos");
    checkErrors();
  } finally {
    const deleted = await request.delete(resource, { headers: await adminHeaders(request) });
    expect(deleted.status()).toBe(204);
  }
}
