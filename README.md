# keycloak-spid-provider

Italian SPID authentication provider for Red Hat build of Keycloak (RHBK) 24.

This guide describes how to integrate a Keycloak realm with the SPID federation.
The Maven build targets RHBK `24.0.3.redhat-00004` on Java 17.

## Prerequisites

- JDK 17 and a checkout of this repository.
- An RHBK 24 installation running on Java 17. Set `KC_HOME` to the installation directory.
- Docker or Podman if you want to run the local SPID demo.

## Install keycloak-spid-provider

### Build the JAR file

From the repository root, build the provider with the Maven Wrapper.

```shell
./mvnw clean verify
```

Maven writes the JAR to `target/spid-provider.jar`.

### Add the provider to Keycloak

Stop Keycloak. Copy the JAR into the `providers` directory and rebuild Keycloak.

```shell
cp target/spid-provider.jar "$KC_HOME/providers/"
"$KC_HOME/bin/kc.sh" build
"$KC_HOME/bin/kc.sh" show-config
```

Look for `kc.provider.file.spid-provider.jar.last-modified` in the output.

To display the standard SPID login button, copy the supplied theme into the `themes` directory.

```shell
cp -r theme/keycloak-spid-only "$KC_HOME/themes/"
```

For a container demo, sign in to `registry.redhat.io` and run `docker build -t keycloak-spid .`
after building the JAR. The [Dockerfile](Dockerfile) uses RHBK 24, a file database and a self-signed certificate.

## Start Keycloak in dev mode

Run the following commands in an isolated development environment.

```shell
"$KC_HOME/bin/kc.sh" --version
"$KC_HOME/bin/kc.sh" start-dev
```

Check that the server reports RHBK 24 and Java 17. Use `--http-port <port_number>` if port 8080 is already in use.

## Repeated deployments and cache

After replacing the JAR, rebuild and restart Keycloak. In development mode, reload the page with the browser cache disabled to check theme changes.

## Manual SPID SAML Check environment

The [local demo](docs/spid-saml-check.md) uses SPID SAML Check 1.10.4 on port 8443.
Follow the setup instructions there to start the container and make Keycloak available at `http://spidsp:8080`.

SPID SAML Check provides two identity provider (IdP) descriptors for the local setup.

- [Demo](https://localhost:8443/demo/metadata.xml) for login and logout with the `privatespid` example.
- [Validator](https://localhost:8443/metadata.xml) for metadata, requests and response tests with the `spidtestidp` example.

## Set up the identity providers

In the Keycloak admin console, select the target realm or create one if required.
Under **Realm settings → Themes**, select `keycloak-spid-only` as the login theme.

### New and existing SPID connections

For new connections, choose **SAML-SPID** in the admin console. Use `saml-spid` as the provider ID in [JSON files](spid-providers/resources/idp) and Admin REST API requests.
The [Keycloak 24.0.3 admin console](https://github.com/keycloak/keycloak/blob/24.0.3/js/apps/admin-ui/src/identity-providers/add/DetailSettings.tsx#L397)
opens the SAML editor when the provider ID contains `saml`. You can edit the SPID level and signature settings there.

**SPID (deprecated)** uses the old provider ID, `spid`, and opens the generic editor.
You can edit entity IDs, URLs, signing certificates and organization details there.
To change the SPID level or signature requirements, use JSON or the Admin REST API.

If you already use `spid`, keep the provider ID and alias when upgrading.
Deleting and recreating an IdP can break existing user links and remove its mappers.
You can add new `saml-spid` connections in the same realm. Both IDs use the same SPID sign-in and logout code.
Users still choose their identity provider by its name or logo on the login page.

### Set up the First Broker Login flow

The example files refer to `First broker login SPID`. Under **Authentication → Flows**, duplicate the built-in **First Broker Login** flow with that name, or set `firstBrokerLoginFlowAlias` in the examples to an existing flow in the target realm.

Keep confirmation and verification of existing accounts enabled. A matching username or email alone is insufficient to link an external identity to an existing account.
The supplied theme shows a local password form only when the flow asks users to prove ownership of an existing account. Test both new and existing accounts before deploying a custom flow.

Use the [realm template](docs/template-realm/realm-export.json) only in an isolated test environment.
It enables `spidtestidp` and includes local endpoints and automatic account linking.
You can upgrade an existing realm without importing it.

### Identity Provider configuration

**Check the alias before creating a connection.** The RHBK 24 creation form uses
the provider ID as the initial alias. If you use `keycloak-spid-only`, create connections
with the provisioning script or the Admin REST API so you can set the
[aliases the theme expects](theme/keycloak-spid-only/login/login.ftl).

#### Using the console

In a test realm, open **Identity providers** and select **SAML-SPID**.
RHBK 24 enables the connection when you save it.
The creation form requires **Client ID** and **Client Secret**. Enter `unused`
in both fields. SPID uses SAML and does not use these OAuth credentials.
Complete the organization details, save, then open the connection to edit its SAML settings.

#### Using the script

The [provisioning script](spid-providers/configure.sh)
creates the selected IdPs and their mappers. Use a fresh test realm such as `my-spid`.
If an alias already exists, the script stops and leaves earlier changes in place.

Before running the script, check the following settings for the local demo.

1. Restrict the script’s `IDP` list to the providers you need. For the login demo, use `IDP=("test/privatespid")`.
2. Both [test files](spid-providers/resources/idp/test) set `enabled` and `trustEmail` to `true`. Set both to `false` in each selected file before importing.
3. Set `config.entityId` to the same Service Provider (SP) ID in every file, for example `http://spidsp:8080/realms/my-spid`. The two examples ship with different values.
4. Set `config.idpEntityId`, the login and logout URLs and the signing certificate from each [IdP descriptor](docs/spid-saml-check.md#test-identity-provider). Replace the sample organization and contact details.

The script authenticates as `admin` in the `master` realm. From the repository root, pass the path to `kcadm.sh`, the server URL and the target realm as positional arguments, in that order.

```shell
./spid-providers/configure.sh "$KC_HOME/bin/kcadm.sh" http://spidsp:8080 my-spid
```

Confirm the displayed server and realm before continuing.
Review the settings and mappers below before enabling each IdP. Keep test IdPs out of production realms.

#### General settings

- **Alias** — Use a stable URL component without spaces. The supplied login theme expects `privatespid` for the demo and `spidtestidp` for the validator.
- **Display name** — Enter a recognizable name for the IdP.
- **Trust Email** — Leave this disabled unless your trust policy explicitly permits it.
- **First broker login flow** — Select the verified flow configured above.
- **Sync mode** — Select `Force`.

Keep the shared SP settings consistent across providers.

- **Organization Names**, **Organization Display Names** and **Organization URLs** — Enter comma-separated values in `<locale>|<text>` format, for example `en|Online services,it|Servizi online` or `en|https://example.org/en,it|https://example.org/it`.
- **Private SP** — Set to `ON` for a private organization or `OFF` for a public administration.
- **IPA Code** — Enter the IPA code for a public SP.
- **VAT Number** and **Fiscal Code** — Enter both for a private SP.
- **Company Name (Other)**, **Phone (Other)** and **Email (Other)** — Enter the technical contact details.
- **Company Name (Billing)**, **Phone (Billing)** and **Email (Billing)** — Enter the billing contact details for a private SP. Leave these fields blank for a public SP.

#### SAML settings

- **Service provider entity ID** — Use the same SP identifier for every IdP, for example `http://spidsp:8080/realms/my-spid` for local tests.
- **Identity provider entity ID** — Use the entity ID from the IdP descriptor.
- **Single Sign-On service URL** and **Single logout service URL** — Use the endpoints for the selected bindings from the IdP descriptor.
- **NameID policy format** — Select `Transient`.
- **Principal type** — Select `Attribute [Name]`.
- **Principal attribute** — Enter `fiscalNumber`.
- **Want AuthnRequests signed** and **Want Assertions signed** — Set both to `ON`.
- **SAML signature key name** — Select `NONE`.
- **Force authentication**, **Validate Signatures** and **Sign service provider metadata** — Set all three to `ON`. Supply the IdP signing certificate from its descriptor.
- **Attribute Consuming Service Index** — Use `1` for the example. If your SP publishes multiple services, use the index of the service you want to request.
- **Attribute Consuming Service Name** — Enter localized names, for example `en|Online services,it|Servizi online`.

#### Requested AuthnContext Constraints

- **Comparison** — Select `Exact` or `Minimum` according to the SPID level your service requires.
- **AuthnContext ClassRefs** — Enter one or more of the following classes in order of preference.
  - `https://www.spid.gov.it/SpidL1`
  - `https://www.spid.gov.it/SpidL2`
  - `https://www.spid.gov.it/SpidL3`

The local examples use `Exact` with `https://www.spid.gov.it/SpidL2`. Save the configuration.

![Example Config](docs/img/example_config.png)

### Configure Identity Provider Mappers

Open the *Mappers* tab for each Identity Provider. If you used the script, check the imported mappers and add only missing ones. To create a mapper manually, click **Add mapper**.

#### User Name attribute

Use **SPID Username Template Importer** with the template `${ATTRIBUTE.fiscalNumber}` and sync mode `Inherit`.
The mapper strips the `TINIT-` prefix from the fiscal number. Choose the target according to the username you want to set.

| Example | Target | What the mapper sets |
| --- | --- | --- |
| Manual configuration | `LOCAL` | The username proposed for the local Keycloak account |
| [Provisioning script](spid-providers/resources/mappers/username_mm.json) | `BROKER_USERNAME` | The username in the brokered identity |

#### Basic attributes

Map the first and last names to the corresponding Keycloak attributes.

| Name       | Mapper Type             | Attribute Name | User Attribute Name | Sync Mode |
|------------|-------------------------|----------------|---------------------|-----------|
| First Name | SPID Attribute Importer | name           | firstName           | inherit   |
| Last Name  | SPID Attribute Importer | familyName     | lastName            | inherit   |

#### Other attributes

The [example mappers](spid-providers/resources/mappers) use the `spid-` prefix for additional attributes. The script creates 15 mappers per IdP, including the username mapper. Add the Company Address mapper (`registeredOffice`) manually if you need it.

| Name            | Mapper Type             | Attribute Name   | User Attribute Name   |
|-----------------|-------------------------|------------------|-----------------------|
| SPID Code       | SPID Attribute Importer | spidCode         | spid-spidCode         |
| Email           | SPID Attribute Importer | email            | spid-email            |
| Tax Id          | SPID Attribute Importer | fiscalNumber     | spid-fiscalNumber     |
| Gender          | SPID Attribute Importer | gender           | spid-gender           |
| Date of Birth   | SPID Attribute Importer | dateOfBirth      | spid-dateOfBirth      |
| Place of Birth  | SPID Attribute Importer | placeOfBirth     | spid-placeOfBirth     |
| County of Birth | SPID Attribute Importer | countyOfBirth    | spid-countyOfBirth    |
| Mobile Phone    | SPID Attribute Importer | mobilePhone      | spid-mobilePhone      |
| Address         | SPID Attribute Importer | address          | spid-address          |
| Digital Address | SPID Attribute Importer | digitalAddress   | spid-digitalAddress   |
| Company Name    | SPID Attribute Importer | companyName      | spid-companyName      |
| Company Address | SPID Attribute Importer | registeredOffice | spid-registeredOffice |
| VAT Number      | SPID Attribute Importer | ivaCode          | spid-ivaCode          |

> Map the SPID email address to `spid-email`. Using Keycloak’s built-in `email` field can let users set a local password through *Forgot Password* if the realm allows password resets.

![Example SPID mappers](docs/img/example_mandatory_mappers.png)

## Generating and configuring Service Provider metadata

After enabling the configured IdPs, open `http(s)://<host>:<port>/realms/<your_realm_name>/spid-sp-metadata`.
For the local demo, use `http://spidsp:8080/realms/my-spid/spid-sp-metadata`.

The combined metadata includes enabled `saml-spid` and `spid` connections.
The first alias in alphabetical order supplies the shared organization and contact data and the mappers for `AttributeConsumingService`.

Keycloak assigns `AssertionConsumerService` (ACS) endpoint indices starting at zero in that same order. Changing `guiOrder` leaves these indices unchanged. Renaming, adding, removing, enabling or disabling an alias can change them. The `AttributeConsumingService` index is a separate setting.

Before registering the metadata, check the organization and contact details against the actual SP configuration.
For example, a public SP supplies its IPA code.

```json
{
  "config": {
    "otherContactCompany": "Example S.p.a.",
    "otherContactPhone": "+39123456789",
    "otherContactEmail": "info@example.it",
    "otherContactIpaCode": "ipa_code",
    "otherContactIsSpPrivate": "false"
  }
}
```

This provider uses the `https://spid.gov.it/invoicing-extensions` namespace
and `CodEORI` element for private SP billing data. The signed descriptor
includes the signing certificate. For encrypted assertions, the aggregate
and per-provider descriptors advertise the active RSA certificate used by
the RHBK 24 broker for decryption.

Verify the exported metadata against the applicable AgID requirements before deployment.
If the ACS indices or certificates change, update the metadata registered with each IdP.

## Testing login and logout

[Register the SP metadata](docs/spid-saml-check.md#register-the-sp-metadata) with the local validator.
Open the [Account application](http://spidsp:8080/realms/my-spid/account/) and select *SPID SAML Check (Private)*.
Follow the [login and logout steps](docs/spid-saml-check.md#testing-login-and-logout) with a level 2 test user.

## Testing response codes

Choose *SPID SAML Check (Public)* to [test a response](docs/spid-saml-check.md#testing-response-codes)
with the `spidtestidp` example.

## Continuous integration

The [automated tests](tests/README.md) run on RHBK 24.0.11 with SPID SAML Check 2.2.5
on port 18443. You can run the full suite or [repeat a single job locally](tests/README.md#run-one-job-locally).
The test harness starts its own services. You can skip the manual demo.

## Acknowledgements

The Java code and parts of the login theme are adapted from or inspired by [Luca Leonardo Scorcia’s SPID provider for Keycloak](https://github.com/italia/spid-keycloak-provider).

This project is released under the [Apache License 2.0](LICENSE), the same license as Keycloak.
