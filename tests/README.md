# Test the SPID provider on RHBK 24

Run the commands below from the repository root. The [test harness](integration/run.sh)
downloads and verifies the Red Hat build of Keycloak (RHBK) 24.0.11 ZIP.
To reuse a local ZIP, set `RHBK_ZIP` to its absolute path. You do not need an
existing Keycloak installation.

## Run the full suite

Use JDK 17, Python 3.10+, Bash, curl, OpenSSL, shasum and unzip. Leave loopback
ports 18082 and 18444 free for Keycloak. Provisioning uses the bundled `kcadm.sh`
and runs without Docker.

The other suites require Docker with `linux/amd64` support and port 18443 for
the official [SPID SAML Check 2.2.5 image](https://github.com/italia/spid-saml-check/tree/v.2.2.5),
pinned by digest. The browser tests also require Node.js 22 and Google Chrome stable.

```sh
python3 -B tests/check-wrapper.py
./mvnw --batch-mode --no-transfer-progress clean verify
bash tests/check-configure.sh
npm ci --ignore-scripts --prefix tests/integration/console
tests/integration/run.sh --console
```

To run all suites except Chrome, skip the npm command and omit `--console`.
The harness creates isolated realms with synthetic users and removes the
temporary server and container on exit.

## Run one job locally

Build the JAR with `./mvnw clean verify` first. For the console, run the npm
command above to install the browser test dependencies. Run one suite at a
time because they share loopback ports.

| Job | Local command after building |
| --- | --- |
| Provisioning Tests | `bash tests/check-configure.sh` then `tests/integration/run.sh --suite provisioning` |
| SPID Integration Tests | `tests/integration/run.sh --suite spid` |
| AgID Conformance Tests | `tests/integration/run.sh --suite agid` |
| Admin Console Tests | `tests/integration/run.sh --suite console` |

* The [Admin CLI test](integration/provision.py) checks provider creation,
  all 15 mapper definitions and duplicate aliases.
* The [demo](integration/mock/README.md) checks signed metadata, login,
  invalid signatures, repeat sign-in, account linking and logout. The SPID job
  also exercises REST import, encrypted assertions and unknown SPID status codes.
* [Service Provider conformance](integration/agid/README.md) covers the public
  and private profiles, signed requests, all 108 SP responses and logout.
* [Chrome](integration/console/README.md) creates and edits both provider
  types, checks the mappers and exercises the SPID login page.

## Continuous integration

The [workflow](../.github/workflows/maven.yml) runs on pushes to any branch,
pull requests to `master` or `main`, tag pushes and manual runs. **Build & Unit Tests**
checks that the wrapper rejects a bad Maven distribution checksum, runs
`./mvnw clean verify` and uploads `target/spid-provider.jar` as `spid-provider`.
The four jobs above then run in parallel, each with its own RHBK instance and
the same JAR. A tag push publishes a release only after all five checks pass.

## Find the results

The AgID suite writes `target/agid/summary.md` and `target/agid/results.json`.
Chrome saves masked screenshots in `target/console/`. GitHub Actions retains the
reports in `spid-agid-results` and the screenshots in `spid-console-screenshots`
for 14 days. Never upload the test database, export files or keys.

[Back to the provider README](../README.md)
