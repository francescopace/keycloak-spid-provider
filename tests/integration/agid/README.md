# Service Provider conformance checks

After `./mvnw clean verify`, run `tests/integration/run.sh --suite agid` to repeat
the AgID Conformance Tests job. The harness launches the official
[SPID SAML Check 2.2.5 image](https://github.com/italia/spid-saml-check/tree/v.2.2.5)
pinned by digest. It creates short-lived certificates, uses synthetic identities
and registers signed SP metadata in the local validator. All browser traffic
stays on loopback. The image supplies both the test catalog and the validator.

## Metadata and requests

For each profile the harness obtains the signed metadata and a new HTTP POST
AuthnRequest with its actual RelayState from Keycloak. It runs the image's
`spid_sp_test` in strict and extra modes. Both must finish, exercise the expected
rule groups and report zero failures. Extra includes the strict rules, so the
summary counts those once. The JSON report lists warnings separately.

The script also checks each applicable local XML schema individually. This
covers SAML metadata, the SPID and Avviso 29 metadata profiles, SAML protocol
and, for the private SP, the billing extension from
[Avviso 29 v3](https://www.agid.gov.it/sites/default/files/repository_files/spid-avviso-n29v3-specifiche_sp_pubblici_e_privati_0.pdf#page=4).

## Response and logout catalog

Each case starts a separate OIDC login with PKCE. The script submits the
AuthnRequest to the validator, requests the named case with its default options
and posts the generated response to the Keycloak broker endpoint. An acceptance
requires the correct OIDC callback and a successful token exchange. A rejection
requires a Keycloak error page or alert and a silent login returning
`login_required`. Case 61 checks the English translation of the correlation
error. Cases 94, 96 and 97 also check the level error. Cases 104–108 and 111
check the corresponding SPID error code. The runner checks the event log for
the two distinct SPID reasons `SpidSamlCheck_62` and `SpidSamlCheck_94` and
requires the correct IdP alias on each event.

The script reads the expected result from the catalog where specified.

* The private SP requests L1 to exercise case 1 with a session index. At L2
  and L3 the validator automatically substitutes case 1-NS. The public SP
  requests L2 with exact comparison for all other cases, including 1-NS.
* Cases 94–96 depend on the requested level. Only 95 matches exact L2.
* The catalog omits explicit OK/KO outcomes for 103, 112 and 113. This
  provider requires `fiscalNumber` and a valid signed assertion, so all three
  must fail authentication.
* Case 1 continues through the validator's HTTP-Redirect logout case, checks the broker
  callback and uses silent login to verify the SSO session before and after logout.

The validator uses a single set of signing credentials per case. Cases 100, 112
and 113 supply alternate credentials that can cause rejection at the response
signature check. These tests establish rejection of the whole message. Case 3
exercises a trusted response with an unsigned assertion.

## Additional regression tests

The SPID Integration Tests job covers the following scenarios. To repeat them
locally, run `tests/integration/run.sh --suite spid`.

The demo exercises the realm template's HTTP POST logout. It checks the metadata
binding, signed LogoutRequest and issuer qualifier, follows the broker callback
and verifies the OIDC state and closed SSO session.

The demo verifies both a local password challenge and reauthentication through
an existing SPID provider when linking a second one. A separate realm contains
two IdPs, only the second of which requires encryption. The test
uses the validator's signer and its installed `xml-encryption` library inside the
container to sign a synthetic assertion, encrypt it with the certificate from
the federated metadata and sign the response. It checks that an existing
`BROKER_ID` link with a compound template resolves to the original user twice.
The user count, federated key and username must stay unchanged with `FORCE` sync.
The broker username must preserve a dollar sign and backslash in a signed attribute
after a lowercase transformation.

On the other alias the first two logins use a partial `LOCAL` template under
`FORCE` with the company attribute absent. Both must produce the same username,
subject and federated link. Switching to a complete template must update the
username on the same account. A returning user retains the same OIDC subject after an
alias transformation and keeps the original username when a secondary attribute
is missing under `IMPORT` and `FORCE`. The same attribute is mandatory if used
in the federated ID. The test also covers a blank username template, a legacy
company key that lost the personal fiscal number and a conflict between two
linked accounts. Each rejection must produce a translated message, leave the
links unchanged and create no SSO session. The runner checks the mapper error
codes and provider aliases in the log.

Another test removes the service name, removes all attribute mappers, then supplies
only a friendly name. Both metadata endpoints must return HTTP 503 in each case.
After restoring the service and mappers the test saves the REST metadata import
and runs the validator on its metadata and signed request. It also compares
the attribute service indexes when the setting is omitted or explicitly zero.
In the two-provider realm, conflicting service indexes or SP entity IDs must produce
HTTP 503 on the aggregate endpoint. The individual descriptor remains available.
The test then checks an implicit realm issuer against a matching explicit entity ID.
Matching indexes at 7 and one L2 reference with `minimum` comparison must
pass AgID validation for the second provider.
The admin API must reject blank certificate entries, whitespace-only SP IDs,
missing SSO endpoints, legacy signature algorithms,
declaration references, multiple levels, incompatible comparison, ForceAuthn,
NameID, principal, signing and response binding settings. Java tests cover invalid
aliases already stored in a realm and verify that the exporter refuses to publish
partial metadata. A valid certificate list with a trailing comma and blank
declaration references must support login without JSON parsing warnings.

The mock also signs an error response with a synthetic unknown status. English
and Italian login pages must show the localized fallback and leave no session.
These extra tests run separately from the 108 response cases.

## Results

See `target/agid/summary.md` and `target/agid/results.json`. The latter contains
rule counts, failures and case IDs without signed messages or session credentials.
The 30 Attribute Authority cases apply to a different role. This local run
does not certify a deployment. Check real endpoint TLS, organization details,
registration and federation interoperability separately in the target environment.
