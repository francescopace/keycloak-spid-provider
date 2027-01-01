#!/usr/bin/env bash
# Exercise the installer from a different working directory, without a Keycloak server.
set -euo pipefail

root=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
sandbox=$(mktemp -d "${TMPDIR:-/tmp}/spid-configure-test.XXXXXXXX")
trap 'rm -rf -- "$sandbox"' EXIT
export KC_HOME="$sandbox/keycloak home" TMPDIR="$sandbox/temp dir" LOG="$sandbox/calls"
mkdir -p "$KC_HOME/bin" "$TMPDIR" "$sandbox/other directory" "$sandbox/cli"
cd "$sandbox/other directory"

cat > "$KC_HOME/bin/kcadm.sh" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
[[ "$0" == "$EXPECTED_CLI" ]]
if [[ $1 == config ]]; then
    [[ $2 == credentials && $3 == --server && $4 == "$SERVER" && $5 == --realm && $6 == master ]]
    [[ $7 == --user && $8 == admin && $9 == --config && ${10} == "$TMPDIR"/*/kcadm.config ]]
    echo session > "${10}"
    action=login
else
    [[ $1 == create && $3 == -r && $4 == "$REALM" && $5 == -f && -s $6 ]]
    [[ $7 == --config && $8 == "$TMPDIR"/*/kcadm.config && -s $8 ]]
    data=$(<"$6")
    if [[ $2 == identity-provider/instances ]]; then
        alias=${6##*/}
        [[ $data == *'"providerId": "saml-spid"'* && $data == *"\"alias\": \"${alias%.json}\""* ]]
        action=provider
    else
        [[ $2 == identity-provider/instances/*/mappers && $6 == "${8%/*}"/* ]]
        alias=${2%/mappers}
        [[ $data == *"\"identityProviderAlias\": \"${alias##*/}\""* && $data != *CHANGE-IT* ]]
        action=mapper
    fi
fi
echo "$action" >> "$LOG"
if [[ $action == "$FAIL_AT" ]]; then exit 47; fi
MOCK
chmod +x "$KC_HOME/bin/kcadm.sh"
cp "$KC_HOME/bin/kcadm.sh" "$sandbox/cli/kcadm.sh"
export PATH="$sandbox/cli:$PATH"

check_run() {
    local expected=$1 calls=$2 result=0
    shift 2
    : > "$LOG"
    bash "$root/spid-providers/configure.sh" "$@" <<<y > "$sandbox/output" || result=$?
    [[ $result == "$expected" && $(wc -l < "$LOG") -eq $calls ]]
    [[ -z $(ls -A "$TMPDIR") ]]
    if [[ $expected == 0 ]]; then
        grep -q '^Done' "$sandbox/output"
    else
        [[ $(<"$sandbox/output") != *Done* ]]
    fi
}

export EXPECTED_CLI="$KC_HOME/bin/kcadm.sh" SERVER=http://localhost:8080 REALM=my-spid FAIL_AT=
check_run 0 225
[[ $(grep -c '^provider$' "$LOG") == 14 && $(grep -c '^mapper$' "$LOG") == 210 ]]
export EXPECTED_CLI="$sandbox/cli/kcadm.sh" SERVER=https://example.invalid REALM="custom realm"
FAIL_AT=provider check_run 47 2 "$EXPECTED_CLI" "$SERVER" "$REALM"
FAIL_AT=mapper check_run 47 3 "$EXPECTED_CLI" "$SERVER" "$REALM"
unset KC_HOME
FAIL_AT=login SERVER=http://localhost:8080 check_run 47 1
echo "PASS SPID provisioning and failure handling"
