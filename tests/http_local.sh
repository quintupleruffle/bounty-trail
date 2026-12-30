#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
server_pid=
cleanup() {
    if [ -n "$server_pid" ]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT HUP INT TERM

python3 -u "$root/tests/http_local_server.py" > "$tmp/port" 2> "$tmp/server.err" &
server_pid=$!
attempt=0
while [ ! -s "$tmp/port" ] && kill -0 "$server_pid" 2>/dev/null; do
    attempt=$((attempt + 1))
    if [ "$attempt" -gt 100 ]; then
        echo "local HTTP fixture did not start" >&2
        exit 1
    fi
    sleep 0.05
done
port=$(cat "$tmp/port")
if [ "$port" = SKIP ]; then
    echo "local HTTP transport test skipped: TCP bind is blocked here" >&2
    exit 0
fi
if [ -z "$port" ]; then
    cat "$tmp/server.err" >&2
    exit 1
fi

c++ -std=c++17 -Wall -Wextra -pedantic -O2 \
    "$root/tests/http_local_test.cpp" "$root/scope_gate.cpp" \
    -o "$tmp/http-local-test" -lcurl
ALL_PROXY=http://127.0.0.1:1 "$tmp/http-local-test" "$port"
