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

The full suite requires Docker with `linux/amd64` support, Python 3.10+, Bash,
OpenSSL, curl, shasum and unzip. The browser test uses Node.js 22 and Google Chrome
stable. Leave loopback ports 18082, 18443 and 18444 free. The script downloads
the Red Hat server ZIP, checks its SHA-256, imports disposable realms and runs
[SPID SAML Check 2.2.5](https://github.com/italia/spid-saml-check/tree/v.2.2.5) locally.
To reuse a previously downloaded ZIP, set `RHBK_ZIP` to its absolute path.

### Continuous integration

The [workflow](.github/workflows/maven.yml) runs on pushes to any branch, pull
requests to `master` or `main`, tag pushes and manual runs. **Build & Unit Tests**
checks that the wrapper rejects a bad Maven distribution checksum, runs
`mvnw clean verify` and uploads the `spid-provider` JAR. Four jobs then run in
parallel, each with its own RHBK instance and the same JAR. A tag push publishes
a release only after all five checks pass.

| Job | Local command after building |
| --- | --- |
| Provisioning Tests | `python3 -B -m unittest discover -s tests/migration -v` then `tests/integration/run.sh --suite provisioning` |
| SPID Integration Tests | `tests/integration/run.sh --suite spid` |
| AgID Conformance Tests | `tests/integration/run.sh --suite agid` |
| Admin Console Tests | `tests/integration/run.sh --suite console` |

Run one suite at a time locally because they share loopback ports. Provisioning
uses the bundled `kcadm.sh` and runs without Docker. For the console, install
the npm dependencies first. Run `tests/integration/run.sh` without arguments
for all suites except Chrome or add `--console` to include it.

* The [wrapper check](tests/check-wrapper.py) uses a temporary cache and a loopback
  server to confirm that the wrapper rejects a download with the wrong checksum.
* The [demo flow](tests/integration/mock/README.md) tests REST metadata import, signed
  descriptors, L2 login, signature rejection, PKCE, fiscal number mapping, repeat
  login and signed HTTP POST logout. It also verifies local password challenges
  and linking a second SPID provider through the first one for an account without a password.
* [Migration tests](tests/integration/migration.py) exercise mixed IdP configurations,
  repeated encrypted logins, conflicting account links, optional username attributes,
  REST import and the rejection of invalid admin settings.
  The SPID Integration Tests job also runs the
  [offline migration test](tests/integration/roundtrip.py). It exports a populated
  realm and imports the converted copy into a fresh database. Before any new login
  it compares user IDs, federated links, IdP aliases, mapper settings and UUIDs.
  Both users then sign in again through their linked IdPs with the same OIDC subjects.
* The [provisioning test](tests/integration/provision.py) uses the bundled Admin CLI
  to create a disabled provider and six mappers. A second attempt must leave them unchanged.
* The [AgID validator](tests/integration/agid/README.md) checks public and private SP
  metadata, AuthnRequests, all 108 SP response cases and the logout case. The results
  are in `target/agid/`. Production endpoints and federation registration require
  separate validation before deployment.
* The [Chrome test](tests/integration/console/README.md) creates and edits both provider types,
  checks the saved settings and both mapper types, then opens the Italian SPID-only
  login page. Masked screenshots are in `target/console/`.

The script stops the services and discards the test realms on exit.
GitHub Actions retains the conformance reports in `spid-agid-results` and
the masked screenshots in `spid-console-screenshots` for 14 days.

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
   Preserve the provider ID, each IdP alias and the existing mapper IDs. Both
   `spid` and `saml-spid` work in the same realm. The upgrade keeps existing
   federated user links and does not rewrite provider IDs. Review the username
   targets, especially on deployments upgraded from Keycloak 24. If you also want
   the native SAML editor, [convert the provider IDs separately](#switch-existing-connections-to-saml-spid).
3. Preserve the public hostname and paths registered with the federation. The default
   Quarkus base path is `/`. If existing endpoints include `/auth`, configure
   `KC_HTTP_RELATIVE_PATH=/auth` consistently or coordinate the URL change with the IdPs.
4. Run the [offline checks](#check-a-realm-export) for **every** realm. Refresh certificates,
   verify the SP and IdP entity IDs, ensure signature checks are enabled and confirm the
   requested SPID level for each provider. Review any automatic account linking and reset flows.
   The new realm template does not change existing realms.
5. Compare the signed metadata with the registered version, including every ACS index,
   binding, certificate, attribute, contact and organization. The aggregate descriptor
   uses alphabetical alias order, so deployments that used `guiOrder` may need to
   register updated ACS indexes. For private SPs the billing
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

### Switch existing connections to `saml-spid`

**Upgrade to RHBK 26 first.** Existing `spid` connections continue to work after
the upgrade. This optional migration enables the native SAML editor for them.
Keep the existing IDs during the upgrade and verify sign-in before proceeding.

On import, RHBK 24 [assigns new mapper UUIDs](https://github.com/keycloak/keycloak/blob/24.0.3/model/jpa/src/main/java/org/keycloak/models/jpa/RealmAdapter.java#L1407-L1416)
even for an unchanged export. Automation that references those UUIDs can then
fail. RHBK 26.6.10 [keeps the IDs supplied in the export](https://github.com/keycloak/keycloak/blob/26.6.10/model/jpa/src/main/java/org/keycloak/models/jpa/JpaIdentityProviderStorageProvider.java#L377-L386).

RHBK 26.6.10 [rejects provider ID changes through Admin REST](https://github.com/keycloak/keycloak/blob/26.6.10/services/src/main/java/org/keycloak/services/resources/admin/IdentityProviderResource.java#L206-L212).
The [offline converter](docs/migrate-spid-provider-id.py) requires Python 3.10+
and changes only `identityProviders[].providerId` from `spid` to `saml-spid`,
including disabled connections. It preserves mapper definitions and copies user
files byte for byte. Federated links and mappers refer to the IdP alias, so even
an alias named `spid` stays `spid`.

1. Rehearse on a copy of the upgraded database. Back up the database and keys,
   record user IDs, federated links and mapper settings, then stop all source nodes.
   Follow the [Red Hat CLI export guide](https://docs.redhat.com/en/documentation/red_hat_build_of_keycloak/26.6/html/server_configuration_guide/importexport-).
   Use a new private directory outside the repository. Exports contain credentials
   and keys. The Admin Console partial export omits data needed for this operation.
   Replace `example` with the realm name.

   ```sh
   umask 077
   "$KC_HOME/bin/kc.sh" export --dir /secure/source --realm example --users different_files
   python3 docs/check-spid-migration.py /secure/source/example-realm.json
   python3 docs/migrate-spid-provider-id.py /secure/source
   ```

2. Resolve any blocking checks and compare the dry-run counts with the source.
   Supply the independently verified total of `users` and `federatedUsers` records
   across all files (42 in this example). A federated identity link does not count
   as an additional user. The converter requires at least one user record, a single
   realm and a new output directory. It leaves the original export untouched.
   If it reports masked data, check the source for placeholder secrets such as
   `**********` in clients created from older templates. Resolve them at the
   source and repeat the CLI export.

   ```sh
   python3 docs/migrate-spid-provider-id.py /secure/source --expected-users 42 --output /secure/converted
   ```

3. On a **separate, stopped RHBK 26.6.10 instance with an empty database**,
   install the same provider and import the converted directory. Verify the target
   database settings first. With `--override=false`, an existing realm is skipped.

   ```sh
   "$KC_HOME/bin/kc.sh" import --dir /secure/converted --override=false
   ```

4. Start the target instance. Before switching traffic or signing in through SPID,
   compare user IDs, federated identities, mapper UUIDs and settings, keys and
   signed SP metadata with the source. Check the same OIDC `sub` on
   repeat login and confirm that no duplicate account appears. Verify external
   user stores separately. RHBK can fill in missing SAML defaults on import.
   Keep the source database intact for rollback and securely dispose of exports
   after verification. CLI exports exclude sessions, event history, workflow state
   and token revocations. Plan for reauthentication and review token validity.

## Configure a realm

For a **new** realm, [realm-export.json](docs/template-realm/realm-export.json) provides
14 disabled `saml-spid` provider examples and their mappers. It includes a user profile with optional
local email and two SPID attributes that users cannot edit. The historical aliases are
examples, not a current federation registry. Configure each IdP with verified metadata
and replace the example SP details before enabling it. The template uses Keycloak's
default first broker login flow and contains no trusted certificates or automatic account
linking. Do not import it over a production realm.

### Add one disabled provider to an existing realm

Preview an alias from the template with [configure.py](spid-providers/configure.py).
The script prints the proposed JSON by default. Run `--help` for the available aliases
and attributes. The `privatespid` example contains fictitious billing details for
a private service provider. Replace these details before use.

```sh
python3 spid-providers/configure.py --realm demo --alias intesigroupid
```

To create the provider, authenticate the Admin CLI against the intended server using
`kcadm.sh config credentials`. Check the server, realm and account before running
`--apply`. Use `--config /path/to/kcadm.config` to select a specific CLI session.

```sh
KCADM="$KC_HOME/bin/kcadm.sh" python3 spid-providers/configure.py \
  --realm demo --alias intesigroupid --apply
```

Creation stops if the alias exists. The script creates the disabled provider first,
then its five standard mappers. A mapper error can leave a partially configured
provider. Inspect it in the console before continuing. The script never updates
or deletes a provider, changes the user profile or enables an alias.

Request extra attributes only where needed. Repeat `--attribute` for each one,
for example `--attribute dateOfBirth`. Add the corresponding managed user attributes
(such as `spid-dateOfBirth`) to the realm profile with appropriate permissions.
Keep the requested attributes consistent across aliases and review the signed metadata.

### Configure a provider in the console

For new connections, choose **SAML-SPID** (provider ID `saml-spid`). RHBK 26.6.10
displays its native SAML settings and Requested AuthnContext Constraints when
you edit this provider.

1. Choose **Identity providers → SAML-SPID** and enter the alias. The initial generic
   form requires **Client ID** and **Client secret**. Enter `unused` for both.
   The XML import discards those placeholders. Do not supply OAuth credentials.
2. Upload trusted IdP metadata to **IdP metadata XML (initial setup)**. Fill in
   the SP organization, contact and billing details. Click **Add**. Keycloak
   parses the file once and saves the provider disabled. The XML is not retained
   in the provider configuration.
3. Review the endpoints and certificates in **SAML settings**, set the SP entity
   ID and attribute service name and confirm the SPID level. Save, add the
   required mappers and enable the provider only after verifying its settings.
   To edit an existing connection, use the saved SAML fields. The file input
   is for initial setup only.

#### Why is `spid` deprecated?

When you edit a connection, the [Keycloak 26.6.10 admin console](https://github.com/keycloak/keycloak/blob/26.6.10/js/apps/admin-ui/src/identity-providers/add/DetailSettings.tsx#L426)
checks whether the provider ID contains `saml`. It opens the native SAML editor
for `saml-spid` and the generic editor for `spid`.

The **SPID (deprecated)** label applies only to the old provider ID. Both IDs
use the same SPID sign-in and logout code. Users still choose their identity
provider by its name or logo on the login page.

#### Choosing `spid` for a new connection

If you select **SPID (deprecated)**, enter the IdP entity ID, sign-in URL and
signing certificates manually. Only **SAML-SPID** offers an XML upload in
the creation form. With `spid`, you can still edit the SPID level, signature
settings and certificates in the generic editor. If it asks for **Client ID**
and **Client secret**, enter `unused` for both.

#### Keeping an existing `spid` connection

Keep its provider ID and alias when upgrading. Existing user links and mappers
stay associated with that alias. You can add new `saml-spid` connections in
the same realm. The combined SP metadata includes enabled providers of both
types. Changing the display name does not switch editors. Avoid deleting and
recreating an IdP just to change its editor, as this can break user links.
Use the [optional offline migration](#switch-existing-connections-to-saml-spid)
to switch editors for existing connections.

The same [upgrade checks](#check-a-realm-export) apply to both IDs. Test a
returning user's sign-in and logout before deploying the upgrade.

#### Importing metadata through the Admin REST API

`POST /admin/realms/{realm}/identity-provider/import-config`
accepts multipart fields `providerId=saml-spid` and `file`. Use `providerId=spid`
for legacy connections. Review the returned configuration before applying it.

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

Use the realm endpoint for federation. The first enabled SPID alias across both IDs in alphabetical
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
