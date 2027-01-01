# SPID browser regression on RHBK 24

Use Node.js 22 and Google Chrome stable. Playwright launches a disposable
headless browser profile on macOS and Linux. Install the pinned dependency
from the repository root with `npm ci --ignore-scripts --prefix tests/integration/console`.

After `./mvnw clean verify`, run `tests/integration/run.sh --suite console` to repeat
the Admin Console Tests job. The harness starts the temporary server at
`http://localhost:18082` and passes the bootstrap password in
`SPID_TEST_PASSWORD`. Use the disposable server only.

Chrome checks the **SAML-SPID** and **SPID (deprecated)** labels on the initial
cards and in the **Add provider** menu. It creates one provider per fresh realm.
On RHBK 24 the generic creation form requires placeholder OAuth fields and
assigns the provider ID as the alias. The test saves the SPID contact details,
edits the native SAML settings and AuthnContext for `saml-spid`, and checks the
generic URL and certificate fields for `spid`. It reloads each editor and
verifies the stored settings, IDs and both SPID mapper types via the Admin API.

The bundled login theme uses a fixed list of IdP aliases. The test adds
connections with those aliases through the Admin API and checks the Italian
login button, broker links and logos for both provider types in the same realm.
Browser errors and failed HTTP responses fail the test. Each realm is deleted
on exit. Screenshots in `target/console/` mask credentials and certificates.
