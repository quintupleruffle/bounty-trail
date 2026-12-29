#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
review_until=$(python3 -c 'from datetime import date,timedelta; print(date.today()+timedelta(days=7))')

"$root/bounty-trail" init status >/dev/null
observation=$("$root/bounty-trail" observe status "Synthetic route")
observation=${observation%% *}
question=$("$root/bounty-trail" ask status "$observation" "Can it be read?")
question=${question%% *}
"$root/bounty-trail" queue status "$question" 3 0 "Read route" "Synthetic test" >/dev/null
assignment=$("$root/bounty-trail" dispatch status worker_one 0)
assignment=${assignment%% *}
"$root/bounty-trail" scope-import status "$root/examples/scope-policy.csv" >/dev/null
"$root/bounty-trail" scope-status status > "$tmp/scope-before.json"
"$root/bounty-trail" broker-status status "$assignment" > "$tmp/before.json"
"$root/bounty-trail" scope-confirm status 1 "synthetic brief" "$review_until" >/dev/null
"$root/bounty-trail" scope-status status > "$tmp/scope-current.json"
"$root/bounty-trail" broker-budget status "$assignment" 2 2 >/dev/null
"$root/bounty-trail" broker-packet status "$assignment" >/dev/null
"$root/bounty-trail" broker-simulate status "$assignment" worker_one 1 GET \
    https://demo.example.test/api/list > "$tmp/decision.json"
"$root/bounty-trail" broker-status status "$assignment" > "$tmp/after.json"
token_path=".data/capabilities/status-${assignment}.token"
packet_path=".data/packets/status-${assignment}.json"
cp "$token_path" "$tmp/original.token"
printf '%064d\n' 0 > "$token_path"
"$root/bounty-trail" broker-status status "$assignment" > "$tmp/bad-token.json"
cp "$tmp/original.token" "$token_path"
chmod 0644 "$packet_path"
"$root/bounty-trail" broker-status status "$assignment" > "$tmp/open-packet.json"
chmod 0600 "$packet_path"
chmod 0755 .data/packets
"$root/bounty-trail" broker-status status "$assignment" > "$tmp/open-dir.json"
chmod 0700 .data/packets
python3 - <<'PY'
import sqlite3
db = sqlite3.connect('.data/status.db')
db.execute("UPDATE scope_confirmations SET expires_on='2020-01-01' "
           "WHERE policy_version=1")
db.commit()
PY
"$root/bounty-trail" scope-status status > "$tmp/scope-expired.json"
if "$root/bounty-trail" broker-simulate status "$assignment" worker_one 1 GET \
    https://demo.example.test/api/after-expiry > "$tmp/expired-decision.json"; then
    echo "broker allowed a request after scope confirmation expired" >&2
    exit 1
fi
if "$root/bounty-trail" broker-packet status "$assignment" >/dev/null 2>&1; then
    echo "worker packet was written after scope confirmation expired" >&2
    exit 1
fi
"$root/bounty-trail" broker-status status "$assignment" > "$tmp/expired.json"
"$root/bounty-trail" broker-revoke status "$assignment" "Synthetic stop" >/dev/null
"$root/bounty-trail" broker-status status "$assignment" > "$tmp/revoked.json"
"$root/bounty-trail" scope-import status "$root/examples/scope-policy.csv" >/dev/null
"$root/bounty-trail" scope-status status > "$tmp/scope-stale.json"
"$root/bounty-trail" broker-status status "$assignment" > "$tmp/stale.json"
"$root/bounty-trail" release status "$assignment" "Synthetic stop" >/dev/null
"$root/bounty-trail" broker-status status "$assignment" > "$tmp/released.json"

python3 - "$tmp/before.json" "$tmp/after.json" "$tmp/revoked.json" \
    "$tmp/stale.json" "$tmp/released.json" "$tmp/decision.json" \
    "$tmp/expired.json" "$tmp/expired-decision.json" <<'PY'
import json, sys
before, after, revoked, stale, released, decision, expired, expired_decision = [
    json.load(open(path)) for path in sys.argv[1:]
]
assert before['assignment_active'] is True
assert before['scope_confirmed'] is False
assert before['budget']['configured'] is False
assert before['capability']['configured'] is False
assert before['worker_setup_ready'] is False
assert 'budget_missing' in before['readiness_blockers']
assert decision['allowed'] is True
assert decision['network_request_sent'] is False
assert after['budget']['configured'] is True
assert after['scope_confirmed'] is True
assert after['budget']['used_requests'] == 1
assert after['budget']['remaining_requests'] == 1
assert after['budget']['used_last_60_seconds'] == 1
assert after['budget']['remaining_last_60_seconds'] == 1
assert after['capability']['configured'] is True
assert after['capability']['revoked'] is False
assert after['worker_setup_ready'] is True
assert after['readiness_blockers'] == []
assert expired['scope_confirmed'] is False
assert expired['worker_setup_ready'] is False
assert 'scope_review_missing_or_expired' in expired['readiness_blockers']
assert expired['budget']['used_requests'] == 1
assert expired_decision['allowed'] is False
assert expired_decision['reason'] == 'scope review missing or expired'
assert expired_decision['fake_transport_called'] is False
assert revoked['capability']['revoked'] is True
assert 'capability_revoked' in revoked['readiness_blockers']
assert stale['budget']['policy_current'] is False
assert stale['scope_confirmed'] is False
assert stale['capability']['policy_current'] is False
assert released['assignment_active'] is False
assert 'assignment_inactive' in released['readiness_blockers']
assert all('token' not in item for item in (before, after, revoked, stale, released))
PY

python3 - "$tmp/bad-token.json" "$tmp/open-packet.json" \
    "$tmp/open-dir.json" <<'PY'
import json, sys
bad_token, open_packet, open_dir = [json.load(open(path)) for path in sys.argv[1:]]
assert bad_token['worker_setup_ready'] is False
assert 'capability_file_missing_or_invalid' in bad_token['readiness_blockers']
assert open_packet['worker_setup_ready'] is False
assert 'packet_missing_or_unsafe' in open_packet['readiness_blockers']
assert open_dir['worker_setup_ready'] is False
assert 'packet_missing_or_unsafe' in open_dir['readiness_blockers']
PY

python3 - "$tmp/scope-before.json" "$tmp/scope-current.json" \
    "$tmp/scope-expired.json" "$tmp/scope-stale.json" "$review_until" <<'PY'
import json, sys
before, current, expired, stale = [json.load(open(path)) for path in sys.argv[1:5]]
assert before['policy_version'] == 1
assert before['rule_count'] > 0
assert before['confirmed'] is False and before['current'] is False
assert current['confirmed'] is True and current['current'] is True
assert current['source_reference'] == 'synthetic brief'
assert current['expires_on'] == sys.argv[5]
assert expired['confirmed'] is True and expired['current'] is False
assert stale['policy_version'] == 2
assert stale['confirmed'] is False and stale['current'] is False
assert all(item['network_request_sent'] is False
           for item in (before, current, expired, stale))
PY
