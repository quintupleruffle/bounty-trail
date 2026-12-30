#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d /tmp/bt.XXXXXX)
server_pid=
cleanup() {
    if [ -n "$server_pid" ]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT HUP INT TERM
cd "$tmp"

if ! python3 - <<'PY'
import os, socket, sys
sock = socket.socket(socket.AF_UNIX)
try:
    sock.bind('probe.sock')
except PermissionError:
    sys.exit(77)
finally:
    sock.close()
os.unlink('probe.sock')
PY
then
    echo "live broker test skipped: Unix sockets are blocked here" >&2
    exit 0
fi

today=$(python3 -c 'from datetime import date; print(date.today())')
review_until=$(python3 -c 'from datetime import date,timedelta; print(date.today()+timedelta(days=7))')
cat > scope.csv <<EOF
effect,origin,path_prefix,methods,source,reviewed_on,expires_on
allow,http://127.0.0.1,/,GET|HEAD,synthetic local policy,$today,$review_until
deny,http://127.0.0.1,/blocked,GET|HEAD,synthetic local policy,$today,$review_until
EOF

"$root/bounty-trail" init live >/dev/null
observation=$("$root/bounty-trail" observe live "Synthetic local route")
observation=${observation%% *}
question=$("$root/bounty-trail" ask live "$observation" "Can it be read?")
question=${question%% *}
"$root/bounty-trail" queue live "$question" 3 0 "Read route" "Synthetic test" >/dev/null
assignment=$("$root/bounty-trail" dispatch live worker_one 0)
assignment=${assignment%% *}
"$root/bounty-trail" scope-import live scope.csv >/dev/null
"$root/bounty-trail" scope-confirm live 1 "synthetic local policy" "$review_until" >/dev/null
"$root/bounty-trail" broker-budget live "$assignment" 2 2 >/dev/null
"$root/bounty-trail" broker-packet live "$assignment" >/dev/null
"$root/bounty-trail" broker-live-authorize live "$assignment" 1 \
    "synthetic local live review" "$review_until" >/dev/null

"$root/bounty-trail" broker-serve-live live 2 10 > server.out 2> server.err &
server_pid=$!
python3 - <<'PY'
import os, time
for _ in range(100):
    if os.path.exists('.data/broker_socket/bounty-trail-broker.sock'):
        break
    time.sleep(0.05)
else:
    raise AssertionError('live broker socket did not appear')
PY

export BOUNTY_TRAIL_BROKER_SOCKET="$tmp/.data/broker_socket/bounty-trail-broker.sock"
export BOUNTY_TRAIL_CAPABILITY_FILE="$tmp/.data/live_capabilities/live-${assignment}.token"
export BOUNTY_TRAIL_EXECUTION_MODE=live
if "$root/bounty-trail-worker" "$assignment" worker_one 1 GET \
    http://127.0.0.1/ok > failed.json; then
    echo "live broker accepted a private address" >&2
    exit 1
fi
if "$root/bounty-trail-worker" "$assignment" worker_one 1 GET \
    http://127.0.0.1/blocked > denied.json; then
    echo "live broker accepted an excluded route" >&2
    exit 1
fi
wait "$server_pid"
server_pid=
"$root/bounty-trail" broker-audit live "$assignment" > audit.json
"$root/bounty-trail" broker-status live "$assignment" > status.json

python3 - <<'PY'
import json
failed = json.load(open('failed.json'))
denied = json.load(open('denied.json'))
audit = json.load(open('audit.json'))
status = json.load(open('status.json'))
assert failed['allowed'] is True
assert failed['transport_status'] == 'failed'
assert 'non-public' in failed['transport_error']
assert failed['network_request_sent'] is None
assert failed['fake_transport_called'] is False
assert denied['allowed'] is False
assert denied['transport_status'] == 'not_run'
assert denied['network_request_sent'] is False
assert len(audit) == 2
assert audit[0]['transport_status'] == 'failed'
assert audit[0]['http_status'] is None
assert audit[1]['transport_status'] == 'not_run'
assert status['budget']['used_requests'] == 1
PY
