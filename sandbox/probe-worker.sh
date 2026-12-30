#!/bin/sh
set -eu

test "$#" -eq 1
test "$(id -u)" -ne 0
test -r "$1"
if (printf x >> "$1") 2>/dev/null; then exit 1; fi
test -r "$BOUNTY_TRAIL_CAPABILITY_FILE"
if (printf x >> "$BOUNTY_TRAIL_CAPABILITY_FILE") 2>/dev/null; then exit 1; fi
test -S "$BOUNTY_TRAIL_BROKER_SOCKET"
test "$(wc -l < /proc/net/route)" -eq 1
reply=$(printf 'PING\n' | socat -T 3 - "UNIX-CONNECT:$BOUNTY_TRAIL_BROKER_SOCKET")
test "$reply" = PONG
printf '%s\n' 'offline worker mount probe passed'
