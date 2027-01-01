#!/usr/bin/env bash
# Run only against an isolated Keycloak distribution and the local AgID image.
set -euo pipefail
cd "$(dirname "$0")/../.."
mock=tests/integration/mock/mock.sh
version=26.6.10.redhat-00001
sha256=a5ae603b16a7a36b7d0c97d8f91f1ce94527e77d1991f9648613d9b932f7c92f
usage() {
    echo "Usage: $0 [--console | --suite provisioning|spid|agid|console]" >&2
    exit 2
}

suite=all
with_console=false
case $# in
    0) ;;
    1) [[ $1 == --console ]] || usage; with_console=true ;;
    2)
        [[ $1 == --suite ]] || usage
        case $2 in
            provisioning|spid|agid|console) suite=$2 ;;
            *) usage ;;
        esac
        ;;
    *) usage ;;
esac

selected() {
    [[ $suite == "$1" || ( $suite == all && ( $1 != console || $with_console == true ) ) ]]
}

work=$(mktemp -d "${TMPDIR:-/tmp}/spid-integration.XXXXXXXX")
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
python3 - "$suite" <<'PY'
import socket
import sys
ports = [18082, 18444]
if sys.argv[1] != "provisioning":
    ports.append(18443)
for port in ports:
    with socket.socket() as sock:
        # A previous suite can leave sockets in TIME_WAIT. Still reject live listeners.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('127.0.0.1', port))
        sock.listen(1)
PY
if [[ -z ${RHBK_ZIP:-} ]]; then
    RHBK_ZIP="$work/rhbk.zip"
    curl -fsSL --retry 3 "https://maven.repository.redhat.com/ga/org/keycloak/keycloak-quarkus-dist/$version/keycloak-quarkus-dist-$version.zip" -o "$RHBK_ZIP"
fi
echo "$sha256  $RHBK_ZIP" | shasum -a 256 -c -
install_server() {
    server="$1/rhbk-26.6.10"
    unzip -q "$RHBK_ZIP" -d "$1"
    cp target/spid-provider.jar "$server/providers/"
    cp -R theme/keycloak-spid-only "$server/themes/"
}

install_server "$work"
mkdir -p "$server/data/import"

# The CLI provisions its own realm and needs no IdP. The other jobs only
# import the realms consumed by their tests.
ready_realm=master
if [[ $suite != provisioning ]]; then
    "$mock" start
    started=true
    "$mock" certificate > "$work/demo.crt"
fi
if selected spid || selected console; then
    ready_realm=spid
    curl -fsS --cacert "$work/demo.crt" https://localhost:18443/demo/metadata.xml -o "$work/demo.xml"
    python3 -B tests/integration/realm.py < "$work/demo.xml" > "$server/data/import/spid-realm.json"
fi
if selected agid; then
    "$mock" catalog > "$work/catalog.json"
fi
if selected agid || selected spid; then
    if [[ $suite == agid ]]; then ready_realm=agid; fi
    curl -fsS --cacert "$work/demo.crt" https://localhost:18443/metadata.xml -o "$work/agid.xml"
    realms=(agid agid-l1)
    if selected spid; then realms+=(migration imported); fi
    for realm in "${realms[@]}"; do
        python3 -B tests/integration/realm.py "$realm" < "$work/agid.xml" > "$server/data/import/$realm-realm.json"
    done
fi
openssl req -newkey rsa:2048 -nodes -x509 -days 2 -subj '/CN=localhost' \
    -addext 'subjectAltName=DNS:localhost' -keyout "$work/key.pem" -out "$work/kc.crt" 2>"$work/openssl.log"
if selected agid || selected spid; then
    cat "$work/demo.crt" "$work/kc.crt" > "$work/both.crt"
fi

# Do not inherit KC_DB, production credentials or configuration from the host.
admin_password=$(python3 -c 'import secrets; print(secrets.token_urlsafe())')
start_server() {
    env -i KC_BOOTSTRAP_ADMIN_USERNAME=spid-test KC_BOOTSTRAP_ADMIN_PASSWORD="$admin_password" \
        HOME="$work" PATH="$PATH" JAVA_HOME="${JAVA_HOME:-}" \
        "$server/bin/kc.sh" start-dev --http-host=127.0.0.1 --http-port=18082 \
        --hostname=localhost --https-port=18444 --https-certificate-file="$work/kc.crt" \
        --https-certificate-key-file="$work/key.pem" "$@" > "$work/server.log" 2>&1 &
    pid=$!
    for _ in {1..120}; do
        kill -0 "$pid" || exit 1
        if curl -fs --max-time 2 "http://localhost:18082/realms/$ready_realm/.well-known/openid-configuration" >/dev/null; then
            return
        fi
        sleep 1
    done
    echo 'Timed out waiting for the local realm' >&2
    exit 1
}

start_server --import-realm
status=0
if selected provisioning; then
    env -i HOME="$work" PATH="$PATH" JAVA_HOME="${JAVA_HOME:-}" KCADM="$server/bin/kcadm.sh" \
        SPID_TEST_PASSWORD="$admin_password" python3 -Bu tests/integration/provision.py || status=1
fi

if selected spid; then
    "$mock" load
fi
if selected spid || selected agid; then
    for realm in "${realms[@]}"; do
        if [[ $realm != imported ]]; then
            "$mock" load "https://localhost:18444/realms/$realm/spid-sp-metadata" "$work/kc.crt"
        fi
    done
fi

if selected spid; then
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
fi
if selected console; then
    SPID_TEST_PASSWORD="$admin_password" SPID_TEST_METADATA="$work/demo.xml" npm --prefix tests/integration/console test || status=1
fi
if selected agid; then
    python3 -Bu tests/integration/conformance.py "$work/both.crt" "$work/catalog.json" || status=1
fi

# Check only events generated by the selected suite.
check_event() {
    local reason=$1 alias=$2 error=$3
    if ! grep -F 'type="IDENTITY_PROVIDER_RESPONSE_ERROR"' "$work/server.log" |
            grep -F "error=\"$error\"" | grep -F "identity_provider=\"$alias\"" |
            grep -F "reason=\"$reason\"" >/dev/null; then
        echo "Missing SPID event with alias $alias and reason $reason" >&2
        status=1
    fi
}
if selected spid; then
    check_event SpidMapper_missingAttribute spidtestidp identity_provider_error
    check_event SpidMapper_missingTemplate spidtestidp identity_provider_error
    check_event SpidMapper_ambiguousId timid identity_provider_error
fi
if selected agid; then
    check_event SpidSamlCheck_62 spidtestidp invalid_saml_response
    check_event SpidSamlCheck_94 spidtestidp invalid_saml_response
fi
if [[ $status -ne 0 ]] || ! selected spid; then exit "$status"; fi

# Exercise an offline handover. Never inherit the developer's database settings.
snapshot() {
    SPID_TEST_PASSWORD="$admin_password" python3 -Bu tests/integration/roundtrip.py \
        "$work/demo.crt" "$1" "$work/snapshot.json"
}

snapshot before
kill "$pid"
wait "$pid" || true
pid=
env -i HOME="$work" PATH="$PATH" JAVA_HOME="${JAVA_HOME:-}" \
    "$server/bin/kc.sh" export --db=dev-file --dir "$work/source" --realm spid --users different_files --users-per-file 1
python3 -B docs/check-spid-migration.py "$work/source/spid-realm.json"
python3 -B docs/migrate-spid-provider-id.py "$work/source"
python3 -B docs/migrate-spid-provider-id.py "$work/source" --expected-users 2 --output "$work/converted"

install_server "$work/destination"
env -i KC_BOOTSTRAP_ADMIN_USERNAME=spid-test KC_BOOTSTRAP_ADMIN_PASSWORD="$admin_password" \
    HOME="$work" PATH="$PATH" JAVA_HOME="${JAVA_HOME:-}" \
    "$server/bin/kc.sh" import --db=dev-file --dir "$work/converted" --override=false
start_server
# The same mock still trusts the original SP metadata.
snapshot after
