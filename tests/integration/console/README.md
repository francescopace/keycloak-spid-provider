# SPID browser regression

Use Node.js 22 and Google Chrome stable. Playwright launches a disposable
headless browser profile on macOS and Linux. Install the pinned dependency
from the repository root with `npm ci --ignore-scripts --prefix tests/integration/console`.

Run `tests/integration/run.sh --console` from the repository root after
`./mvnw clean verify`. The harness starts the temporary server at
`http://localhost:18082` and passes the
bootstrap password as `SPID_TEST_PASSWORD` to
`npm --prefix tests/integration/console test`. Use the disposable server only.

The test reads the demo IdP certificate and URLs from the fixture, creates
a separate realm, then uses the admin console to add the provider, update
the requested SPID level, and create two mappers. It compares the saved
values with the admin API, opens the Italian login page and checks the
provider link and images. It deletes the temporary realm on exit.

Screenshots in `target/console/` mask the certificate and client secret.
The RHBK 26.6.10 generic provider form requires both OAuth fields, so the
test fills them with `unused`. The console reports an accessibility
diagnostic for each read-only mapper ID and name. The test counts those
four diagnostics separately and fails on other browser errors.
