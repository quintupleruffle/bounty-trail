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
trap cleanup EXIT
cd "$tmp"

if python3 - <<'PY'
import os, socket, sys
path = 'socket-probe.sock'
sock = socket.socket(socket.AF_UNIX)
try:
    sock.bind(path)
except PermissionError:
    sys.exit(77)
finally:
    sock.close()
if os.path.exists(path):
    os.unlink(path)
PY
then
    :
else
    status=$?
    if [ "$status" -eq 77 ]; then
        echo "multi-action socket test skipped: Unix sockets are blocked here" >&2
        exit 0
    fi
    exit "$status"
fi

"$root/bounty-trail" init multi >/dev/null
observation=$("$root/bounty-trail" observe multi "Synthetic route")
observation=${observation%% *}
question=$("$root/bounty-trail" ask multi "$observation" "Can it be read?")
question=${question%% *}
"$root/bounty-trail" queue multi "$question" 3 0 "Read route" "Synthetic test" >/dev/null
assignment=$("$root/bounty-trail" dispatch multi worker_one 0)
assignment=${assignment%% *}
"$root/bounty-trail" scope-import multi "$root/examples/scope-policy.csv" >/dev/null
review_until=$(python3 -c 'from datetime import date,timedelta; print(date.today()+timedelta(days=7))')
"$root/bounty-trail" scope-confirm multi 1 "synthetic brief" "$review_until" >/dev/null
"$root/bounty-trail" broker-budget multi "$assignment" 2 2 >/dev/null
"$root/bounty-trail" broker-packet multi "$assignment" >/dev/null
if "$root/bounty-trail" broker-serve multi 0 >/dev/null 2>&1; then
    echo "zero action limit was accepted" >&2
    exit 1
fi
if "$root/bounty-trail" broker-serve multi 3 0 >/dev/null 2>&1; then
    echo "zero idle limit was accepted" >&2
    exit 1
fi

"$root/bounty-trail" broker-serve multi 3 2 >"$tmp/server.out" 2>"$tmp/server.err" &
server_pid=$!
python3 - <<'PY'
import os, time
for _ in range(100):
    if os.path.exists('.data/broker_socket/bounty-trail-broker.sock'):
        break
    time.sleep(0.05)
else:
    raise AssertionError('broker socket did not appear')
PY

export BOUNTY_TRAIL_BROKER_SOCKET=.data/broker_socket/bounty-trail-broker.sock
export BOUNTY_TRAIL_CAPABILITY_FILE=".data/capabilities/multi-${assignment}.token"
"$root/bounty-trail-worker" "$assignment" worker_one 1 GET \
    https://demo.example.test/api/first >"$tmp/first.json"
if "$root/bounty-trail-worker" "$assignment" worker_one 1 GET \
    https://demo.example.test/admin >"$tmp/denied.json"; then
    echo "excluded route was allowed" >&2
    exit 1
fi
"$root/bounty-trail-worker" "$assignment" worker_one 1 HEAD \
    https://demo.example.test/api/second >"$tmp/second.json"
wait "$server_pid"
server_pid=
test ! -e .data/broker_socket/bounty-trail-broker.sock

python3 - "$tmp/first.json" "$tmp/denied.json" "$tmp/second.json" "$assignment" <<'PY'
import json, sqlite3, sys
first, denied, second = [json.load(open(path)) for path in sys.argv[1:4]]
assert first['allowed'] is True
assert denied['allowed'] is False
assert second['allowed'] is True
assert all(item['network_request_sent'] is False for item in (first, denied, second))
db = sqlite3.connect('.data/multi.db')
assignment = int(sys.argv[4][1:])
assert db.execute('SELECT COUNT(*) FROM broker_audit WHERE assignment_id=?',
                  (assignment,)).fetchone()[0] == 3
assert db.execute('SELECT used_requests FROM broker_limits WHERE assignment_id=?',
                  (assignment,)).fetchone()[0] == 2
PY
