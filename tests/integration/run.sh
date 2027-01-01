#!/usr/bin/env bash
# Run only against an isolated Keycloak distribution and the local AgID image.
set -euo pipefail
cd "$(dirname "$0")/../.."
mock=tests/integration/mock/mock.sh
version=26.6.10.redhat-00001
sha256=a5ae603b16a7a36b7d0c97d8f91f1ce94527e77d1991f9648613d9b932f7c92f
if [[ $# -gt 1 || ( $# -eq 1 && ${1:-} != --console ) ]]; then
    echo "Usage: $0 [--console]" >&2
    exit 2
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/spid-integration.XXXXXXXX")
server="$work/rhbk-26.6.10"
started=false
pid=

# Invoked by the EXIT trap.
# shellcheck disable=SC2329
cleanup() {
    local status=$?
    if [[ -n ${pid:-} ]]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
        if [[ $status -ne 0 ]]; then
            grep -E 'ERROR:|Failed to start' "$work/server.log" | tail -n 15 >&2 || true
        fi
    fi
    if [[ $started == true ]]; then "$mock" stop || status=1; fi
    rm -rf -- "$work"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

[[ -f target/spid-provider.jar ]] || { echo 'Build first with ./mvnw clean verify' >&2; exit 1; }
python3 - <<'PY'
import socket
for port in (18082, 18443, 18444):
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', port))
PY
if [[ -z ${RHBK_ZIP:-} ]]; then
    RHBK_ZIP="$work/rhbk.zip"
    curl -fsSL --retry 3 "https://maven.repository.redhat.com/ga/org/keycloak/keycloak-quarkus-dist/$version/keycloak-quarkus-dist-$version.zip" -o "$RHBK_ZIP"
fi
echo "$sha256  $RHBK_ZIP" | shasum -a 256 -c -
unzip -q "$RHBK_ZIP" -d "$work"
cp target/spid-provider.jar "$server/providers/"
cp -R theme/keycloak-spid-only "$server/themes/"
mkdir -p "$server/data/import"

"$mock" start
started=true
"$mock" certificate > "$work/demo.crt"
curl -fsS --cacert "$work/demo.crt" https://localhost:18443/demo/metadata.xml |
    python3 -B tests/integration/realm.py > "$server/data/import/spid-realm.json"
"$mock" catalog > "$work/catalog.json"
curl -fsS --cacert "$work/demo.crt" https://localhost:18443/metadata.xml -o "$work/agid.xml"
for realm in agid agid-l1 migration imported; do
    python3 -B tests/integration/realm.py "$realm" < "$work/agid.xml" > "$server/data/import/$realm-realm.json"
done
openssl req -newkey rsa:2048 -nodes -x509 -days 2 -subj '/CN=localhost' \
    -addext 'subjectAltName=DNS:localhost' -keyout "$work/key.pem" -out "$work/kc.crt" 2>"$work/openssl.log"
cat "$work/demo.crt" "$work/kc.crt" > "$work/both.crt"

# Do not inherit KC_DB, production credentials or configuration from the host.
admin_password=$(python3 -c 'import secrets; print(secrets.token_urlsafe())')
env -i KC_BOOTSTRAP_ADMIN_USERNAME=spid-test KC_BOOTSTRAP_ADMIN_PASSWORD="$admin_password" \
    HOME="$work" PATH="$PATH" JAVA_HOME="${JAVA_HOME:-}" \
    "$server/bin/kc.sh" start-dev --http-host=127.0.0.1 --http-port=18082 \
    --hostname=localhost --https-port=18444 --https-certificate-file="$work/kc.crt" \
    --https-certificate-key-file="$work/key.pem" --import-realm > "$work/server.log" 2>&1 &
pid=$!
for _ in {1..120}; do
    kill -0 "$pid" || exit 1
    if curl -fs --max-time 2 http://localhost:18082/realms/spid/.well-known/openid-configuration >/dev/null; then
        "$mock" load
        for realm in agid agid-l1 migration; do
            "$mock" load "https://localhost:18444/realms/$realm/spid-sp-metadata" "$work/kc.crt"
        done
        status=0
        SPID_TEST_PASSWORD="$admin_password" python3 -Bu tests/integration/check.py "$work/demo.crt" || status=1
        if ! grep -q 'error="invalid_signature"' "$work/server.log"; then
            echo 'Missing invalid_signature event from the demo' >&2
            status=1
        fi
        SPID_TEST_PASSWORD="$admin_password" python3 -Bu tests/integration/linking.py "$work/demo.crt" || status=1
        SPID_TEST_PASSWORD="$admin_password" python3 -Bu tests/integration/migration.py "$work/both.crt" || status=1
        if grep -q 'Could not json-deserialize AuthContextDeclRefs' "$work/server.log"; then
            echo 'Unexpected declaration reference parsing error' >&2
            status=1
        fi
        if [[ ${1:-} == --console ]]; then
            SPID_TEST_PASSWORD="$admin_password" npm --prefix tests/integration/console test || status=1
        fi
        python3 -Bu tests/integration/conformance.py "$work/both.crt" "$work/catalog.json" || status=1
        for reason in SpidSamlCheck_62 SpidSamlCheck_94 SpidMapper_missingAttribute SpidMapper_missingTemplate SpidMapper_ambiguousId; do
            alias=spidtestidp
            error=invalid_saml_response
            if [[ "$reason" == SpidMapper_* ]]; then error=identity_provider_error; fi
            if [[ "$reason" == SpidMapper_ambiguousId ]]; then alias=timid; fi
            if ! grep -F 'type="IDENTITY_PROVIDER_RESPONSE_ERROR"' "$work/server.log" |
                    grep -F "error=\"$error\"" | grep -F "identity_provider=\"$alias\"" |
                    grep -F "reason=\"$reason\"" >/dev/null; then
                echo "Missing SPID event with alias $alias and reason $reason" >&2
                status=1
            fi
        done
        exit "$status"
    fi
    sleep 1
done
echo 'Timed out waiting for the local realm' >&2
exit 1
