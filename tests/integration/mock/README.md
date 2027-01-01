# Local SPID demo IdP

The script runs the [AgID SPID SAML Check demo](https://github.com/italia/spid-saml-check/tree/v.2.2.5)
on loopback. It requires Bash, curl and Docker with `linux/amd64` support.
Use a disposable Keycloak realm and synthetic identities.

From the repository root, start the demo and fetch its metadata.

```sh
mkdir -p target
tests/integration/mock/mock.sh start
tests/integration/mock/mock.sh certificate > target/spid-demo.crt
curl --cacert target/spid-demo.crt -fsS https://localhost:18443/demo/metadata.xml
```

Configure the Keycloak SPID provider with the signing certificate from
`IDPSSODescriptor`, issuer `https://localhost:18443/demo` and SSO and SLO
URL `https://localhost:18443/demo/samlsso`. Keep signature verification
enabled. The local self-signed certificate is generated on each start and
expires after seven days. Refresh the provider certificate after restarting.
The certificate command exports the public certificate only.

Configure the SP organization, assertion consumer service, logout URL and
requested attributes, including `fiscalNumber`. Register the SP metadata
after any relevant configuration change.

```sh
tests/integration/mock/mock.sh load http://localhost:18082/realms/spid/spid-sp-metadata
```

The URL shown is the default. The script fetches it on the host and pipes
the XML into AgID's metadata parser and store in the container. This avoids
host aliases and keeps the original SP URLs intact.

Start a SPID L2 login from Keycloak. Use the demo account `ada` with
password `password123` and confirm the attribute release. The demo posts
the signed response to the SP. The demo handles logout by redirecting the
browser to the first logout URL in the SP metadata. To remove the container
and its test data, run `tests/integration/mock/mock.sh stop`.
