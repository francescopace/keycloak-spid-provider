#!/usr/bin/env bash
set -euo pipefail

# The AgID 2.2.5 release image only ships for x86-64.
image=italia/spid-saml-check:2.2.5@sha256:46db12d254ce1aacc592891104093107e108cb7953f9b4f6b2009e0522a6fdb9
name=keycloak-spid-agid-demo
label=keycloak-spid.integration=agid-demo
base=https://localhost:18443/demo
here=$(cd "$(dirname "$0")" && pwd)

container_id() {
    local id
    id=$(docker ps -q --filter "label=$label" --filter "name=^/$name$")
    [[ -n "$id" ]] || { echo "Start the demo IdP first." >&2; return 1; }
    echo "$id"
}

case "${1:-}" in
    start)
        id=$(docker run --rm -d --platform linux/amd64 --name "$name" --label "$label" \
            -p 127.0.0.1:18443:18443 -e NODE_HTTPS_PORT=18443 \
            -w /spid-saml-check/src --entrypoint /bin/bash "$image" \
            -ec '. ~/.nvm/nvm.sh; node -e "$1"; exec node server/spid-saml-check.js' \
            bash "$(cat "$here/configure.js")")
        # Stop only the container just created if readiness fails or is interrupted.
        trap 'docker stop "$id" >&2' EXIT
        trap 'exit 130' INT TERM
        for _ in {1..60}; do
            if curl -ksf --max-time 2 "$base/metadata.xml" | grep -q "$base/samlsso"; then
                echo "$base/metadata.xml"
                trap - EXIT
                exit 0
            fi
            sleep 1
        done
        docker logs --tail 20 "$id" >&2
        exit 1
        ;;
    certificate)
        docker exec "$(container_id)" cat /tmp/spid-demo.crt
        ;;
    load)
        id=$(container_id)
        url=${2:-http://localhost:18082/realms/spid/spid-sp-metadata}
        options=()
        if [[ -n ${3:-} ]]; then options=(--cacert "$3"); fi
        curl -fsS --max-time 20 ${options[@]+"${options[@]}"} "$url" | docker exec -i "$id" \
            /bin/bash -ec '. ~/.nvm/nvm.sh; exec node -e "$1" "$2"' \
            bash "$(cat "$here/import.js")" "$url" | tail -n 1
        ;;
    catalog)
        docker exec "$(container_id)" /bin/bash -ec '. ~/.nvm/nvm.sh; exec node -e "$1"' \
            bash "$(cat "$here/catalog.js")"
        ;;
    descriptors)
        docker exec -i "$(container_id)" python3 -c "$(cat "$here/../agid/descriptors.py")"
        ;;
    encrypted-fixture|status-fixture)
        docker exec -i "$(container_id)" /bin/bash -ec '. ~/.nvm/nvm.sh; exec node -e "$1"' \
            bash "$(cat "$here/$1.js")"
        ;;
    stop)
        id=$(container_id)
        docker stop "$id"
        ;;
    *)
        echo "Usage: $0 start | certificate | catalog | descriptors | encrypted-fixture | status-fixture | load [SP_METADATA_URL [CA_CERTIFICATE]] | stop" >&2
        exit 2
        ;;
esac
