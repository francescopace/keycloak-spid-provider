#!/bin/bash

set -euo pipefail

# Optional arguments: kcadm.sh path, server URL and target realm.
KCADM=${1:-${KC_HOME:+$KC_HOME/bin/}kcadm.sh}
KSERVER=${2:-http://localhost:8080}
KTREALM=${3:-my-spid}
resources=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/resources

# List of identity providers
IDP=(
"infocertid"
"namirialid"
"lepidaid"
"arubaid"
"etnaid"
"sielteid"
"infocamereid"
"intesigroupid"
"timid"
"spiditaliaid"
"posteid"
"teamsystemid"
"test/privatespid"
"test/spidtestidp"
)

# Keep the CLI session and generated mappers private to this run.
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/spid-providers.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

kcadm() {
    "$KCADM" "$@" --config "$work/kcadm.config"
}

kcadm config credentials --server "$KSERVER" --realm master --user admin
echo "Creating SPID providers on $KSERVER in realm $KTREALM"
read -r -n 1 -p "Press any key to continue..."

for idp in "${IDP[@]}"; do
    idp_alias=${idp##*/}
    echo "Creating Identity Provider with alias $idp_alias"
    kcadm create identity-provider/instances -r "$KTREALM" -f "$resources/idp/$idp.json"
    echo "Creating custom mappers for provider $idp_alias"
    for file in "$resources"/mappers/*.json; do
        sed "s/CHANGE-IT/$idp_alias/" "$file" > "$work/mapper.json"
        kcadm create "identity-provider/instances/$idp_alias/mappers" -r "$KTREALM" -f "$work/mapper.json"
    done
done

echo "Done. Created ${#IDP[@]} SPID providers and their mappers."
