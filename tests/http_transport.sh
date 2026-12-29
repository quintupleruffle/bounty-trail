#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

c++ -std=c++17 -Wall -Wextra -pedantic -O2 \
    "$root/tests/http_transport_test.cpp" \
    "$root/scope_gate.cpp" -o "$tmp/http-transport-test" -lcurl
"$tmp/http-transport-test"
