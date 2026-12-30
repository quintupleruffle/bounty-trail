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

"$root/bounty-trail" init socket >/dev/null
observation=$("$root/bounty-trail" observe socket "Synthetic route")
observation=${observation%% *}
asset=$("$root/bounty-trail" asset-add socket route "GET demo.example.test/api/list" "synthetic")
asset=${asset%% *}
"$root/bounty-trail" asset-link socket "$asset" "$observation" >/dev/null
question=$("$root/bounty-trail" ask socket "$observation" "Can it be read?")
question=${question%% *}
"$root/bounty-trail" queue socket "$question" 3 0 "Read route" "Synthetic test" >/dev/null
assignment=$("$root/bounty-trail" dispatch socket worker_one 0)
assignment=${assignment%% *}
"$root/bounty-trail" scope-import socket "$root/examples/scope-policy.csv" >/dev/null
review_until=$(python3 -c 'from datetime import date,timedelta; print(date.today()+timedelta(days=7))')
"$root/bounty-trail" scope-confirm socket 1 "synthetic brief" "$review_until" >/dev/null
"$root/bounty-trail" broker-budget socket "$assignment" 2 2 >/dev/null
"$root/bounty-trail" broker-packet socket "$assignment" >/dev/null
if "$root/bounty-trail" broker-packet socket "$assignment" >/dev/null 2>&1; then
    echo "broker packet was overwritten" >&2
    exit 1
fi
token=$(python3 - "$assignment" <<'PY'
import json, os, stat, sys
path = '.data/packets/socket-' + sys.argv[1] + '.json'
secret_path = '.data/capabilities/socket-' + sys.argv[1] + '.token'
assert stat.S_IMODE(os.stat('.data').st_mode) == 0o700
assert stat.S_IMODE(os.stat('.data/socket.db').st_mode) == 0o600
assert stat.S_IMODE(os.stat('.data/packets').st_mode) == 0o700
assert stat.S_IMODE(os.stat('.data/capabilities').st_mode) == 0o700
assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
assert stat.S_IMODE(os.stat(secret_path).st_mode) == 0o600
packet = json.load(open(path))
assert packet['assignment_id'] == int(sys.argv[1][1:])
assert packet['worker'] == 'worker_one'
assert packet['policy_version'] == 1
assert packet['broker_supported_methods'] == ['GET', 'HEAD']
assert packet['request_budget'] == {
    'max_requests': 2, 'used_requests': 0, 'per_minute': 2
}
assert packet['question']['text'] == 'Can it be read?'
assert packet['observation']['text'] == 'Synthetic route'
assert packet['tests'] == []
assert len(packet['scope_rules']) == 2
assert packet['scope_rules_guidance_only'] is True
assert 'capability_token' not in packet
token = open(secret_path).read().strip()
assert len(token) == 64
assert token not in open(path).read()
print(token)
PY
)

if python3 - <<'PY'
import os, socket, sys
probe = '.data/socket-probe.sock'
sock = socket.socket(socket.AF_UNIX)
try:
    sock.bind(probe)
except PermissionError:
    sys.exit(77)
finally:
    sock.close()
if os.path.exists(probe):
    os.unlink(probe)
PY
then
    :
else
    status=$?
    if [ "$status" -eq 77 ]; then
        echo "broker socket test skipped: Unix sockets are blocked here" >&2
        exit 0
    fi
    exit "$status"
fi

send_action() {
    request=$1
    output=$2
    "$root/bounty-trail" broker-serve-once socket > "$tmp/server.out" \
        2> "$tmp/server.err" &
    server_pid=$!
    python3 - "$request" "$output" <<'PY'
import json, os, socket, stat, sys, time
path = '.data/broker_socket/bounty-trail-broker.sock'
for _ in range(100):
    if os.path.exists(path):
        break
    time.sleep(0.05)
else:
    raise AssertionError('broker socket did not appear')
assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
sock = socket.socket(socket.AF_UNIX)
sock.connect(path)
sock.sendall(sys.argv[1].encode() + b'\n')
parts = []
while True:
    part = sock.recv(4096)
    if not part:
        break
    parts.append(part)
sock.close()
response = b''.join(parts).decode()
json.loads(response)
open(sys.argv[2], 'w').write(response)
PY
    wait "$server_pid"
    server_pid=
    test ! -e .data/broker_socket/bounty-trail-broker.sock
}

send_worker() {
    output=$1
    "$root/bounty-trail" broker-serve-once socket > "$tmp/server.out" \
        2> "$tmp/server.err" &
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
    BOUNTY_TRAIL_BROKER_SOCKET=.data/broker_socket/bounty-trail-broker.sock \
    BOUNTY_TRAIL_CAPABILITY_FILE=".data/capabilities/socket-${assignment}.token" \
        "$root/bounty-trail-worker" "$assignment" worker_one 1 GET \
        https://demo.example.test/api/second > "$output"
    wait "$server_pid"
    server_pid=
    test ! -e .data/broker_socket/bounty-trail-broker.sock
}

send_worker_report() {
    output=$1
    "$root/bounty-trail" broker-serve-once socket > "$tmp/server.out" \
        2> "$tmp/server.err" &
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
    BOUNTY_TRAIL_BROKER_SOCKET=.data/broker_socket/bounty-trail-broker.sock \
    BOUNTY_TRAIL_CAPABILITY_FILE=".data/capabilities/socket-${assignment}.token" \
        "$root/bounty-trail-worker" report "$assignment" worker_one 1 \
        "A second synthetic note" > "$output"
    wait "$server_pid"
    server_pid=
}

if "$root/bounty-trail-worker" "$assignment" worker_one 1 GET \
    https://demo.example.test/api/list >/dev/null 2>&1; then
    echo "worker client ran without its broker and capability" >&2
    exit 1
fi
printf '%0100d\n' 0 > .data/capabilities/too-big.token
if BOUNTY_TRAIL_BROKER_SOCKET=.data/broker_socket/bounty-trail-broker.sock \
    BOUNTY_TRAIL_CAPABILITY_FILE=.data/capabilities/too-big.token \
    "$root/bounty-trail-worker" "$assignment" worker_one 1 GET \
    https://demo.example.test/api/list >/dev/null 2>&1; then
    echo "worker client accepted an oversized capability" >&2
    exit 1
fi

send_action "${assignment}$(printf '\t')worker_one$(printf '\t')1$(printf '\t')GET$(printf '\t')https://demo.example.test/api/list?token=synthetic$(printf '\t')$token" \
    "$tmp/socket-allowed.json"
send_action "${assignment}$(printf '\t')worker_one$(printf '\t')1$(printf '\t')GET$(printf '\t')https://demo.example.test/admin$(printf '\t')$token" \
    "$tmp/socket-denied.json"
send_action "${assignment}$(printf '\t')worker_one$(printf '\t')1$(printf '\t')GET$(printf '\t')https://demo.example.test/api/list$(printf '\t')$(printf '%064d' 0)" \
    "$tmp/socket-bad-token.json"
send_action "${assignment}$(printf '\t')worker_one" \
    "$tmp/socket-malformed.json"
send_action "${assignment}$(printf '\t')worker_one$(printf '\t')1$(printf '\t')GET$(printf '\t')https://demo.example.test/api/$(printf '\r')$(printf '\t')$token" \
    "$tmp/socket-control.json"
send_worker "$tmp/socket-second.json"
send_action "REPORT$(printf '\t')${assignment}$(printf '\t')worker_one$(printf '\t')1$(printf '\t')A synthetic note$(printf '\t')$token" \
    "$tmp/report-allowed.json"
send_worker_report "$tmp/report-worker.json"
send_action "REPORT$(printf '\t')${assignment}$(printf '\t')worker_one$(printf '\t')1$(printf '\t')Bad token note$(printf '\t')$(printf '%064d' 0)" \
    "$tmp/report-bad-token.json"
send_action "${assignment}$(printf '\t')worker_one$(printf '\t')1$(printf '\t')GET$(printf '\t')https://demo.example.test/api/third$(printf '\t')$token" \
    "$tmp/socket-exhausted.json"
"$root/bounty-trail" broker-revoke socket "$assignment" "Synthetic stop" >/dev/null
send_action "${assignment}$(printf '\t')worker_one$(printf '\t')1$(printf '\t')GET$(printf '\t')https://demo.example.test/api/after-revoke$(printf '\t')$token" \
    "$tmp/socket-revoked.json"
send_action "REPORT$(printf '\t')${assignment}$(printf '\t')worker_one$(printf '\t')1$(printf '\t')After revoke$(printf '\t')$token" \
    "$tmp/report-revoked.json"
"$root/bounty-trail" scope-import socket "$root/examples/scope-policy.csv" >/dev/null
send_action "${assignment}$(printf '\t')worker_one$(printf '\t')2$(printf '\t')GET$(printf '\t')https://demo.example.test/api/after-policy$(printf '\t')$token" \
    "$tmp/socket-stale.json"
"$root/bounty-trail" release socket "$assignment" "Synthetic stop" >/dev/null
send_action "${assignment}$(printf '\t')worker_one$(printf '\t')2$(printf '\t')GET$(printf '\t')https://demo.example.test/api/after-release$(printf '\t')$token" \
    "$tmp/socket-released.json"
"$root/bounty-trail" broker-reports socket "$assignment" > "$tmp/reports.json"
"$root/bounty-trail" broker-status socket "$assignment" > "$tmp/report-status.json"
report_id=$(python3 - "$tmp/reports.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1]))[0]['id'])
PY
)
"$root/bounty-trail" report-promote socket "P$report_id" \
    "Reviewed synthetic lead" >/dev/null
if "$root/bounty-trail" report-promote socket "P$report_id" \
    "Duplicate lead" >/dev/null 2>&1; then
    echo "worker report was promoted twice" >&2
    exit 1
fi
"$root/bounty-trail" broker-reports socket "$assignment" > "$tmp/reports-after.json"
"$root/bounty-trail" asset-map socket > "$tmp/asset-after.json"
"$root/bounty-trail" export-json socket > "$tmp/items-after.json"

python3 - "$tmp/socket-allowed.json" "$tmp/socket-denied.json" \
    "$tmp/socket-bad-token.json" "$tmp/socket-malformed.json" \
    "$tmp/socket-control.json" "$tmp/socket-second.json" \
    "$tmp/socket-exhausted.json" "$tmp/socket-revoked.json" \
    "$tmp/socket-stale.json" \
    "$tmp/socket-released.json" "$assignment" "$token" <<'PY'
import json, sqlite3, sys
allowed, denied, bad_token, malformed, control, second, exhausted, revoked, stale, released = [
    json.load(open(path)) for path in sys.argv[1:11]
]
assert allowed['allowed'] is True
assert allowed['fake_transport_called'] is True
assert allowed['network_request_sent'] is False
assert denied['allowed'] is False
assert denied['fake_transport_called'] is False
assert bad_token['allowed'] is False
assert bad_token['reason'] == 'worker capability missing or invalid'
assert malformed['allowed'] is False
assert control['allowed'] is False
assert second['allowed'] is True
assert exhausted['allowed'] is False
assert 'budget' in exhausted['reason']
assert revoked['allowed'] is False
assert 'capability' in revoked['reason']
assert stale['allowed'] is False
assert 'capability' in stale['reason']
assert released['allowed'] is False
assert released['reason'] == 'assignment is not active'
db = sqlite3.connect('.data/socket.db')
assignment = int(sys.argv[11][1:])
records = db.execute('SELECT allowed,target_without_query FROM broker_audit '
                     'WHERE assignment_id=? ORDER BY id', (assignment,)).fetchall()
assert len(records) == 8
assert sum(row[0] for row in records) == 2
assert all('synthetic' not in row[1] for row in records)
assert sys.argv[12] not in str(records)
assert sys.argv[12] not in open(sys.argv[6]).read()
protocol = db.execute('SELECT reason FROM broker_protocol_audit').fetchall()
assert len(protocol) == 2
assert all(row[0] == 'invalid or failed broker request' for row in protocol)
assert sys.argv[12] not in str(protocol)
assert db.execute('SELECT revoked FROM broker_capabilities WHERE assignment_id=?',
                  (assignment,)).fetchone()[0] == 1
work = db.execute('SELECT work FROM assignments WHERE id=?',
                  (assignment,)).fetchone()[0]
assert db.execute('SELECT detail FROM work_events WHERE work=? AND '
                  'action=?', (work, 'capability_revoked')).fetchone()[0] == 'Synthetic stop'
PY

python3 - "$tmp/report-allowed.json" "$tmp/report-worker.json" \
    "$tmp/report-bad-token.json" "$tmp/report-revoked.json" \
    "$tmp/reports.json" "$token" "$tmp/report-status.json" <<'PY'
import json, sys
allowed, worker, bad_token, revoked, reports = [
    json.load(open(path)) for path in sys.argv[1:6]
]
assert allowed['saved'] is True and worker['saved'] is True
assert allowed['network_request_sent'] is False
assert worker['network_request_sent'] is False
assert bad_token['saved'] is False
assert bad_token['reason'] == 'worker capability missing or invalid'
assert revoked['saved'] is False
assert revoked['reason'] == 'worker capability missing or invalid'
assert [item['note'] for item in reports] == [
    'A synthetic note', 'A second synthetic note'
]
assert all(item['worker'] == 'worker_one' for item in reports)
assert sys.argv[6] not in str(reports)
assert json.load(open(sys.argv[7]))['worker_report_count'] == 2
PY

python3 - "$tmp/reports-after.json" "$tmp/asset-after.json" \
    "$tmp/items-after.json" "$asset" <<'PY'
import json, sys
reports = json.load(open(sys.argv[1]))
promoted = reports[0]['promoted_observation_id']
assert isinstance(promoted, int)
assert reports[1]['promoted_observation_id'] is None
items = json.load(open(sys.argv[3]))
observation = next(item for item in items if item['id'] == promoted)
assert observation['kind'] == 'observation'
assert observation['text'] == 'Reviewed synthetic lead'
assert 'worker report P' in observation['detail']
asset_map = json.load(open(sys.argv[2]))
asset = next(item for item in asset_map['assets']
             if item['id'] == int(sys.argv[4][1:]))
assert any(item['id'] == promoted for item in asset['observations'])
PY
