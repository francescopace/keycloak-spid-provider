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
check the corresponding SPID error code. The runner checks the RHBK 24 log for
both validation errors `SpidSamlCheck_62` and `SpidSamlCheck_94`.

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

A dedicated realm checks metadata imported through the Admin REST API.
RHBK 24 supplies the IdP endpoints and certificates. The test supplies the SP
settings, verifies consistent attribute service indices of 1 and 0 in metadata
and signed requests, and runs the validator with index 1.

The mock also signs an error response with a synthetic unknown status. English
and Italian login pages must show the localized fallback and leave no session.
These extra tests run separately from the 108 response cases.

## Results

See `target/agid/summary.md` and `target/agid/results.json`. The latter contains
rule counts, failures and case IDs without signed messages or session credentials.
The 30 Attribute Authority cases apply to a different role. This local run
does not certify a deployment. Check real endpoint TLS, organization details,
registration and federation interoperability separately in the target environment.
