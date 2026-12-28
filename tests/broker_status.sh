#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"

"$root/bounty-trail" init status >/dev/null
observation=$("$root/bounty-trail" observe status "Synthetic route")
observation=${observation%% *}
question=$("$root/bounty-trail" ask status "$observation" "Can it be read?")
question=${question%% *}
"$root/bounty-trail" queue status "$question" 3 0 "Read route" "Synthetic test" >/dev/null
assignment=$("$root/bounty-trail" dispatch status worker_one 0)
assignment=${assignment%% *}
"$root/bounty-trail" scope-import status "$root/examples/scope-policy.csv" >/dev/null
"$root/bounty-trail" broker-status status "$assignment" > "$tmp/before.json"
"$root/bounty-trail" broker-budget status "$assignment" 2 2 >/dev/null
"$root/bounty-trail" broker-simulate status "$assignment" worker_one 1 GET \
    https://demo.example.test/api/list > "$tmp/decision.json"
"$root/bounty-trail" broker-status status "$assignment" > "$tmp/after.json"
"$root/bounty-trail" broker-revoke status "$assignment" "Synthetic stop" >/dev/null
"$root/bounty-trail" broker-status status "$assignment" > "$tmp/revoked.json"
"$root/bounty-trail" scope-import status "$root/examples/scope-policy.csv" >/dev/null
"$root/bounty-trail" broker-status status "$assignment" > "$tmp/stale.json"
"$root/bounty-trail" release status "$assignment" "Synthetic stop" >/dev/null
"$root/bounty-trail" broker-status status "$assignment" > "$tmp/released.json"

python3 - "$tmp/before.json" "$tmp/after.json" "$tmp/revoked.json" \
    "$tmp/stale.json" "$tmp/released.json" "$tmp/decision.json" <<'PY'
import json, sys
before, after, revoked, stale, released, decision = [
    json.load(open(path)) for path in sys.argv[1:]
]
assert before['assignment_active'] is True
assert before['budget']['configured'] is False
assert before['capability']['configured'] is False
assert decision['allowed'] is True
assert decision['network_request_sent'] is False
assert after['budget']['configured'] is True
assert after['budget']['used_requests'] == 1
assert after['budget']['remaining_requests'] == 1
assert after['budget']['used_last_60_seconds'] == 1
assert after['budget']['remaining_last_60_seconds'] == 1
assert after['capability']['configured'] is True
assert after['capability']['revoked'] is False
assert revoked['capability']['revoked'] is True
assert stale['budget']['policy_current'] is False
assert stale['capability']['policy_current'] is False
assert released['assignment_active'] is False
assert all('token' not in item for item in (before, after, revoked, stale, released))
PY
