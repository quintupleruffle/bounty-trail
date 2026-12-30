#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d /tmp/bt-live.XXXXXX)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

# This binary uses a link substitute, with no production transport bypass flag.
c++ -std=c++17 -Wall -Wextra -pedantic -O2 \
    "$root/main.cpp" "$root/scope_gate.cpp" "$root/broker.cpp" \
    "$root/broker_socket.cpp" "$root/tests/live_transport_fixture.cpp" \
    -o "$tmp/bounty-trail-fixture" -lsqlite3
c++ -std=c++17 -Wall -Wextra -pedantic -O2 \
    "$root/worker_client.cpp" "$root/broker_socket.cpp" \
    -o "$tmp/bounty-trail-worker"

BOUNTY_TRAIL_TEST_LIVE_CLI="$tmp/bounty-trail-fixture" \
BOUNTY_TRAIL_TEST_WORKER="$tmp/bounty-trail-worker" \
    python3 "$root/tests/live_contract_test.py" "${1:-LiveContractTest}"
