#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"${CXX:-c++}" -std=c++17 -Wall -Wextra -pedantic -O2 \
    "$root/tests/broker_test.cpp" "$root/broker.cpp" "$root/scope_gate.cpp" \
    -o "$tmp/broker-test"
"$tmp/broker-test"
