#!/bin/sh
set -eu
umask 077

cd "$(dirname "$0")/.."
command -v docker >/dev/null
command -v curl >/dev/null
docker info >/dev/null

test_dir=$(mktemp -d)
network="acme-client2-pebble-$$"
container="acme-client2-pebble-$$"
dns_container="acme-client2-pebble-dns-$$"
challtestsrv="acme-client2-challtestsrv-$$"
cleanup() {
    exit_code=$?
    trap - EXIT
    if [ "$exit_code" -ne 0 ]; then
        docker logs "$container" >&2 || true
        docker logs "$dns_container" >&2 || true
        docker logs "$challtestsrv" >&2 || true
    fi
    docker rm -f "$container" "$dns_container" "$challtestsrv" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null 2>&1 || true
    rm -rf "$test_dir"
    exit "$exit_code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

set --
if [ "$(uname -s)" = Linux ]; then
    set -- --add-host host.docker.internal:host-gateway
fi
docker run --detach --name "$container" \
    --publish 127.0.0.1::14000 --publish 127.0.0.1::15000 \
    --env PEBBLE_VA_ALWAYS_VALID=0 --env PEBBLE_VA_NOSLEEP=1 \
    --env PEBBLE_WFE_NONCEREJECT=0 --env PEBBLE_AUTHZREUSE=0 \
    --env PEBBLE_ALTERNATE_ROOTS=0 --env PEBBLE_CHAIN_LENGTH=1 \
    --mount "type=bind,src=$PWD/tests/pebble-config.json,dst=/test/pebble-config.json,readonly" \
    "$@" ghcr.io/letsencrypt/pebble:2.8.0@sha256:d9080f68f6cb6af8d82134ab26de0aaaf312ac9cba42aecc6d3aede6cb63007b \
    -config /test/pebble-config.json -strict=false

docker network create "$network" >/dev/null
docker run --detach --name "$challtestsrv" \
    --network "$network" --network-alias challtestsrv \
    --publish 127.0.0.1::8055 \
    ghcr.io/letsencrypt/pebble-challtestsrv:2.8.0@sha256:c6ea5f6193517b3c7a02431b928234caf9db29a7a8abca4c0b337403468b650d \
    -dns01 :8053 -management :8055 -http01 "" -https01 "" -tlsalpn01 ""

docker run --detach --name "$dns_container" \
    --network "$network" \
    --publish 127.0.0.1::14000 --publish 127.0.0.1::15000 \
    --env PEBBLE_VA_ALWAYS_VALID=0 --env PEBBLE_VA_NOSLEEP=1 \
    --env PEBBLE_WFE_NONCEREJECT=0 --env PEBBLE_AUTHZREUSE=0 \
    --env PEBBLE_ALTERNATE_ROOTS=0 --env PEBBLE_CHAIN_LENGTH=1 \
    --mount "type=bind,src=$PWD/tests/pebble-eab-config.json,dst=/test/pebble-config.json,readonly" \
    ghcr.io/letsencrypt/pebble:2.8.0@sha256:d9080f68f6cb6af8d82134ab26de0aaaf312ac9cba42aecc6d3aede6cb63007b \
    -config /test/pebble-config.json -strict=false -dnsserver challtestsrv:8053

acme_address=$(docker port "$container" 14000/tcp)
management_address=$(docker port "$container" 15000/tcp)
dns_acme_address=$(docker port "$dns_container" 14000/tcp)
dns_management_address=$(docker port "$dns_container" 15000/tcp)
challtestsrv_address=$(docker port "$challtestsrv" 8055/tcp)

curl --silent --show-error --fail --insecure \
    --retry 10 --retry-delay 1 --retry-connrefused --retry-all-errors \
    --connect-timeout 2 --max-time 3 \
    "https://$acme_address/dir" >/dev/null
curl --silent --show-error --fail --insecure --connect-timeout 2 --max-time 5 \
    "https://$management_address/roots/0" --output "$test_dir/root.pem"

curl --silent --show-error --fail --insecure \
    --retry 10 --retry-delay 1 --retry-connrefused --retry-all-errors \
    --connect-timeout 2 --max-time 3 \
    "https://$dns_acme_address/dir" >/dev/null
curl --silent --show-error --fail --insecure --connect-timeout 2 --max-time 5 \
    "https://$dns_management_address/roots/0" --output "$test_dir/dns-root.pem"

PEBBLE_DIRECTORY_URL="https://$acme_address/dir" \
PEBBLE_DNS_DIRECTORY_URL="https://$dns_acme_address/dir" \
PEBBLE_CHALLTESTSRV_URL="http://$challtestsrv_address" \
PEBBLE_TEST_DIR="$test_dir" \
    cargo test --locked --test pebble -- --ignored --nocapture