# SPID browser regression

Use Node.js 22 and Google Chrome stable. Playwright launches a disposable
headless browser profile on macOS and Linux. Install the pinned dependency
from the repository root with `npm ci --ignore-scripts --prefix tests/integration/console`.

After `./mvnw clean verify`, run `tests/integration/run.sh --suite console` to repeat
the Admin Console Tests job. The harness starts the temporary server at
`http://localhost:18082` and passes the
bootstrap password and the path to the mock IdP XML as `SPID_TEST_PASSWORD` and
`SPID_TEST_METADATA`. Use the disposable server only.

Chrome checks the **SAML-SPID** and **SPID (deprecated)** labels on the initial
cards and in the **Add provider** menu. It creates separate realms for
`saml-spid` and `spid`. Both creation forms
require placeholder OAuth fields. The native case uploads the demo XML, checks
that the connection stays disabled until explicitly enabled, edits the native
SAML and AuthnContext fields, and verifies that the uploaded XML and placeholders
are absent from the saved model. The legacy case uses the generic SAML fields.

Both cases exercise the SPID contact details, two mapper types, saved settings
after reload, mixed-provider login links and bundled logos. Each realm is deleted
on exit. Screenshots in `target/console/` mask metadata and credential fields.
The test accounts for the four known accessibility diagnostics from the read-only
mapper ID and name per case. Other browser errors fail the test.
