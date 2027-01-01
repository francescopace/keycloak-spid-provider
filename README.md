# keycloak-spid-provider

Italian SPID identity broker for **Red Hat build of Keycloak 26.6.10** on Java 21.
The provider uses the SAML broker shipped with the server and adds SPID request qualifiers,
response checks, fiscal number mapping and service provider metadata.

## Build and test

Use JDK 21 and unzip. The Maven Wrapper 3.3.4 scripts verify the pinned SHA-256
checksum when downloading Maven 3.9.15. They ignore any old wrapper JAR left in
the checkout. Maven resolves the Red Hat artifacts from
[Red Hat GA](https://maven.repository.redhat.com/ga/). The server provides the Keycloak libraries at runtime.

```sh
python3 -B tests/check-wrapper.py
./mvnw clean verify
python3 -B -m unittest discover -s tests/migration -v
npm ci --ignore-scripts --prefix tests/integration/console
tests/integration/run.sh --console
```

The integration tests require Docker with `linux/amd64` support, Python 3.10+, Bash,
OpenSSL, curl, shasum and unzip. The browser test uses Node.js 22 and Google Chrome
stable. To run just the protocol tests, skip the npm command and omit `--console`.
Leave loopback ports 18082, 18443 and 18444 free. The script downloads the Red Hat
server ZIP, checks its SHA-256, imports disposable realms and runs
[SPID SAML Check 2.2.5](https://github.com/italia/spid-saml-check/tree/v.2.2.5) locally.
To reuse a previously downloaded ZIP, set `RHBK_ZIP` to its absolute path.

GitHub Actions runs the same commands for pull requests to `main` and `master`, pushes
to those branches and release tags. It also supports manual runs.

* The [wrapper check](tests/check-wrapper.py) uses a temporary cache and a loopback
  server to confirm that the wrapper rejects a download with the wrong checksum.
* The [demo flow](tests/integration/mock/README.md) tests REST metadata import, signed
  descriptors, L2 login, signature rejection, PKCE, fiscal number mapping, repeat
  login and signed HTTP POST logout. It also verifies local password challenges
  and linking a second SPID provider through the first one for an account without a password.
* [Migration tests](tests/integration/migration.py) exercise mixed IdP configurations,
  repeated encrypted logins, conflicting account links, optional username attributes,
  REST import and the rejection of invalid admin settings.
* The [AgID validator](tests/integration/agid/README.md) checks public and private SP
  metadata, AuthnRequests, all 108 SP response cases and the logout case. The results
  are in `target/agid/`. Production endpoints and federation registration require
  separate validation before deployment.
* The [Chrome test](tests/integration/console/README.md) creates and edits an IdP,
  checks the saved settings and both mapper types, then opens the Italian SPID-only
  login page. Masked screenshots are in `target/console/`.

The script stops both services and discards the test realms on exit. CI retains
the reports and screenshots for 14 days in the `spid-test-results` artifact.

## Deploy on Red Hat build of Keycloak

Stop the server before replacing providers. Copy the JAR into the distribution and run the
build with the same build-time options as the target environment. For a container, do
this in the image build before starting any replicas.

```sh
cp target/spid-provider.jar "$KC_HOME/providers/"
"$KC_HOME/bin/kc.sh" build
```

For the optional SPID-only login page, install a fresh copy of the theme. Move any existing
copy outside the themes directory first. Old template overrides interfere with the new
`keycloak.v2` parent.

```sh
cp -R theme/keycloak-spid-only "$KC_HOME/themes/"
```

Start the configured server with `"$KC_HOME/bin/kc.sh" start --optimized`. Enable the
`keycloak-spid-only` login theme under **Realm settings → Themes** after configuring
a working provider. The theme displays the enabled SPID providers exposed on the login
page. Keep an independent administrative login available.

## Migrating an existing deployment

1. Follow the [Red Hat migration guide](https://docs.redhat.com/en/documentation/red_hat_build_of_keycloak/26.6/html-single/migration_guide/index)
   for the source distribution and the [upgrade guide](https://docs.redhat.com/en/documentation/red_hat_build_of_keycloak/26.6/html-single/upgrading_guide/index)
   for the target. Rehearse on a copy of the database. Back up the database, keys, deployment,
   configuration, themes and existing SP metadata before cutover.
2. Install the matching server and provider together. Changing the Maven version alone
   leaves the running server unchanged. Remove the old provider from the deployment.
   Keep the provider ID `spid`, each IdP alias and the existing mapper IDs. Existing
   federated user links depend on those identifiers.
3. Preserve the public hostname and paths registered with the federation. The default
   Quarkus base path is `/`. If existing endpoints include `/auth`, configure
   `KC_HTTP_RELATIVE_PATH=/auth` consistently or coordinate the URL change with the IdPs.
4. Run the [offline checks](#check-a-realm-export) for **every** realm. Refresh certificates,
   verify the SP and IdP entity IDs, ensure signature checks are enabled and confirm the
   requested SPID level for each provider. Review any automatic account linking and reset flows.
   The new realm template does not change existing realms.
5. Compare the signed metadata with the registered version, including every ACS index,
   binding, certificate, attribute, contact and organization. For private SPs the billing
   extension now uses `https://spid.gov.it/invoicing-extensions` and `CodEORI`.
   Test a new user, a returning user, account linking, invalid responses and logout
   in staging. Run the required AgID validation cases before going live.
   Some malformed or invalid messages now reach a
   native Keycloak error page before the SPID-specific checks.
6. Stop the old nodes for the final migration. To roll back after a database migration,
   stop the new nodes and restore the matching pre-upgrade database, distribution, keys
   and provider together. Do not start an old server against an upgraded schema.

### Check a realm export

Run the [migration check](docs/check-spid-migration.py) locally on a single realm export.
Keep the export private. The script reads a file or standard input, lists affected aliases
and field names, and leaves the export unchanged.

```sh
python3 docs/check-spid-migration.py /path/to/realm-export.json
```

Exit codes are 0 for no blocking issues, 1 for invalid enabled SPID providers and 2 for
unreadable or malformed input. Review warnings even when the command succeeds. Verify
certificate validity, realm keys and existing user links separately in staging.

* Use the same SP `entityId` for all enabled SPID aliases. Check older exports
  for IdP identifiers copied into this field. Each IdP has its own `idpEntityId`
  and must have a nonblank `singleSignOnServiceUrl` from its trusted metadata.
  An omitted or empty SP ID uses the public realm issuer. A value consisting
  only of whitespace is invalid. The preflight rejects
  conflicting explicit values and warns when only some aliases have an explicit
  ID. Keycloak can resolve the public URL and checks the effective values at export.
* Select exactly one SPID level per provider. Remove any legacy
  `authnContextDeclRefs` entries. The SPID level uses a class reference and cannot
  be combined with a declaration reference. Review legacy level lists, `better`
  and `maximum` against the assurance policy before choosing `exact` or `minimum`.
  For L2 or higher, use L2 with `minimum`. This also accepts L3. Enable `forceAuthn`
  for L2 and L3. Empty declaration references are normalized to `[]`.
* Synchronize the server and IdP clocks. `allowedClockSkew` only affects the
  native SAML broker. The additional SPID checks still enforce the issue time,
  validity interval and expiration without a tolerance.
* Check the signing certificates and all four signature flags listed below.
  Remove blank entries from `signingCertificate`, including leading or repeated
  commas inside a rollover list. Surrounding whitespace and a trailing comma
  after a valid certificate are accepted by the broker.
  For `signatureAlgorithm`, use `RSA_SHA256` (the default when omitted) or
  `RSA_SHA512`. Replace legacy values such as `RSA_SHA1` before enabling the alias.
* Set `nameIDPolicyFormat` to `urn:oasis:names:tc:SAML:2.0:nameid-format:transient`.
  Select `ATTRIBUTE` or `FRIENDLY_ATTRIBUTE` and set `principalAttribute` to the
  corresponding name from the IdP. Verify the attribute is present on every login.
* Check the registered attribute consuming service index. The REST importer and
  existing configurations without an index default to 1. Explicit indexes from 0 to
  65535 are preserved. All enabled aliases must resolve to the same index. For example,
  if one alias uses 7, set 7 explicitly on the others. A mismatch in either the
  effective index or the SP entity ID makes the realm metadata endpoint return
  HTTP 503. Individual descriptors remain available for diagnosis. This index
  selects the requested attributes and is independent of the assertion consumer
  endpoint index.
* Correct invalid aliases before importing an export. RHBK can abort startup on a
  failed import. If an incompatible enabled alias is already in the database, that
  alias cannot authenticate or handle callbacks. The realm metadata endpoint returns
  HTTP 503 to preserve registered ACS indexes. Keycloak can still close local sessions, but skips
  remote logout for the invalid alias. Check the server log for the alias and cause.
* For encrypted assertions, provision an active `ENC` key pair with a certificate for
  each required algorithm. Older deployments reused a signing certificate. Compare
  the new encryption certificate with the one held by each IdP and register the
  updated metadata before switching traffic.

## Configure a realm

For a **new** realm, [realm-export.json](docs/template-realm/realm-export.json) provides
12 disabled provider examples and their mappers. It includes a user profile with optional
local email and two SPID attributes that users cannot edit. The historical aliases are
examples, not a current federation registry. Configure each IdP with verified metadata
and replace the example SP details before enabling it. The template uses Keycloak's
default first broker login flow and contains no trusted certificates or automatic account
linking. Do not import it over a production realm.

Under **Identity providers**, select **SPID**. The generic creation form in RHBK 26.6.10
also requires **Client ID** and **Client secret**. Enter `unused` for both. SPID uses
SAML certificates, so keep real OAuth credentials out of these fields.
The admin REST endpoint
`POST /admin/realms/{realm}/identity-provider/import-config` accepts a metadata file
with multipart fields `providerId=spid` and `file`. Review the returned configuration
before applying it to an IdP.

| Setting | Value |
| --- | --- |
| SP entity ID | Same public SP identifier for every SPID alias in the realm |
| IdP entity ID, SSO and SLO URLs | From the current trusted metadata for this IdP |
| IdP signing certificates | Base64 X.509, comma-separated during rollover. Keycloak checks certificate validity |
| Signature settings | Enable `validateSignature`, `wantAssertionsSigned`, `wantAuthnRequestsSigned` and `signSpMetadata`. Use RSA SHA-256 or SHA-512 |
| NameID and principal | Transient NameID, principal type `ATTRIBUTE`, attribute `fiscalNumber` |
| Authentication context | Enter one URI in the console, e.g. `https://www.spid.gov.it/SpidL2`. REST accepts a JSON array with one URI encoded as a string. Select `exact` for that level alone or `minimum` for that level and higher. Enable `forceAuthn` for L2 and L3 |
| Bindings | Set `postBindingResponse=true` and leave artifact responses disabled. Choose request and logout bindings according to the registered endpoints |
| Attribute consuming service | Set the registered index and localized service names, e.g. `it\|Servizi online,en\|Online services` |
| Organization and contacts | Localized names, display names and URLs, technical contact and IPA code for public SPs, VAT and fiscal details for private SPs. Set billing details when applicable |

### Mappers and account linking

Add **SPID Username Template Importer** with the default template
`${ATTRIBUTE.fiscalNumber}`, target `LOCAL` and sync mode `INHERIT`.
Check existing mappers for an omitted or blank template. The preflight rejects
these configurations, and login fails with `SpidMapper_missingTemplate` until
the template is fixed. As in the provider for Keycloak 18.0.6,
the mapper removes a leading `TINIT-` from template attributes, including
`companyFiscalNumber`, on all three targets. If upgrading from 1.0.10 or earlier,
check for stored values that still include the prefix. Other mappers see the signed values.

When a `LOCAL` template includes `${ATTRIBUTE.fiscalNumber}`, the personal fiscal
number must be present. Missing secondary attributes expand to empty text as in
the previous provider. For example, `${ATTRIBUTE.fiscalNumber}-${ATTRIBUTE.companyFiscalNumber}`
produces `XYZ-` for `TINIT-XYZ` without company data. With `FORCE`, an incomplete
template leaves an existing username unchanged. All referenced attributes are
required for other local templates and for `BROKER_ID` and `BROKER_USERNAME`.

Check custom templates before cutover, especially when `FORCE` can update a username
at every login. Dollar signs and backslashes in attribute values are now preserved
literally. Compare existing federated IDs and usernames if you used these characters.
An older parser could consume a second variable after a transformation.
For example, `${ATTRIBUTE.fiscalNumber | lowercase}@${ALIAS}` could previously yield
`XYZ` for `TINIT-XYZ` and alias `alpha`. New links use `xyz@alpha`.

For `BROKER_ID`, use a stable identifier. The preflight warns about `${NAMEID}`
and `${UUID}` because the former is transient and the latter changes at each login.
The mapper checks links on that IdP only. If the template uses
`fiscalNumber`, the old expansion must have retained it, including when it precedes
a transformed alias. For a custom key without `fiscalNumber`, the old expansion
must retain an attribute and all variables except the alias. Choose attributes that
uniquely identify one user. A company identifier alone can be shared by several people.

If the old key fails these checks or both keys are already linked, login stops.
Verify ownership against the original records and reconcile the federated IDs
before retrying. Check both the OIDC `sub` and `preferred_username` for returning
users in staging.

Add **SPID Attribute Importer** for each requested attribute.

| SAML attribute | Keycloak user attribute |
| --- | --- |
| `name` | `firstName` |
| `familyName` | `lastName` |
| `fiscalNumber` | `spid-fiscalNumber` |
| `email` | `spid-email` |

Declare additional user attributes in the realm's user profile and restrict who can edit
them. Keep the SPID email separate from the local recovery address. Check the existing
first broker login flow before enabling another IdP. Automatically linking an existing
account by username or email can grant access without proving ownership of that account.
During link verification the SPID-only theme shows the other SPID providers offered
by Keycloak. Users without a local password can prove ownership through an existing
provider. The local password form appears only during reauthentication for linking
when the realm permits it. The initial login page remains SPID-only.

### Publish SP metadata

Use the realm endpoint for federation. The first enabled SPID alias in alphabetical
order supplies the shared configuration, organization, billing data and attribute mappers.
Keep the service and mapper configuration consistent across aliases.
Set at least one service name in `attributeConsumingServiceName` and provide at
least one requested attribute. Set **Attribute Name** on each SPID Attribute
Importer, even when **Friendly Name** is supplied. The preflight warns about
incomplete settings on the first enabled alias. Check custom metadata mappers
separately. You can save the provider before adding the mappers. Both export
endpoints return HTTP 503 if the resulting service lacks a name or requested
attributes, or if any requested attribute lacks a name.

The federated descriptor includes the compatible encryption certificates for **all**
enabled aliases that require them. An export that lacks a required key fails with HTTP 500.

| Endpoint relative to the public base URL | Content |
| --- | --- |
| `/realms/{realm}/spid-sp-metadata` | All enabled SPID aliases, ACS indexes starting at 0. Returns 404 if none is enabled |
| `/realms/{realm}/broker/{alias}/endpoint/descriptor` | Single alias, ACS index 1 |
| `/realms/{realm}/broker/{alias}/endpoint` | Login and logout callback |

Enabling or renaming an alias can change the order of the aggregated endpoints.
Review and register the updated metadata with the federation before relying on it.

### Diagnose login failures

For an unknown SPID status code the login page displays a generic localized
message. Known codes retain their specific translations.

For SPID response checks, inspect the `reason` field of the
`IDENTITY_PROVIDER_RESPONSE_ERROR` event with error `invalid_saml_response`.
It contains only the check code, for example `SpidSamlCheck_62`. The
`identity_provider` field identifies the alias. The user sees the localized
explanation. Errors detected earlier by the native SAML broker can have
different event details.

For mapper failures, the same event records `identity_provider_error` and a reason
of `SpidMapper_ambiguousId`, `SpidMapper_missingAttribute` or `SpidMapper_missingTemplate`.
Review the federated links for the first case and the configured templates and
requested attributes for the others.

## Acknowledgements

This project builds on work by Luca Leonardo Scorcia in
[italia/spid-keycloak-provider](https://github.com/italia/spid-keycloak-provider).
It is distributed under the [Apache License 2.0](LICENSE).
