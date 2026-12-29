#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
review_until=$(python3 -c 'from datetime import date,timedelta; print(date.today()+timedelta(days=7))')
too_late=$(python3 -c 'from datetime import date,timedelta; print(date.today()+timedelta(days=8))')
rule_until=$(python3 -c 'from datetime import date,timedelta; print(date.today()+timedelta(days=1))')
after_rule=$(python3 -c 'from datetime import date,timedelta; print(date.today()+timedelta(days=2))')
today=$(python3 -c 'from datetime import date; print(date.today())')

"$root/bounty-trail" init lab
"$root/bounty-trail" scope lab "Only the demo host is in scope"
observation=$("$root/bounty-trail" observe lab 'Saw an "export" route' "manual browsing")
observation=${observation%% *}
question=$("$root/bounty-trail" ask lab "$observation" "Does it require a session?")
question=${question%% *}
test_id=$("$root/bounty-trail" plan lab "$question" "Compare normal and signed-out access" "Signed-out access is denied")
test_id=${test_id%% *}
"$root/bounty-trail" result lab "$test_id" expected "The signed-out request was denied"

blocked_observation=$("$root/bounty-trail" observe lab "Invitations require phone verification")
blocked_observation=${blocked_observation%% *}
blocked_question=$("$root/bounty-trail" ask lab "$blocked_observation" "Can this path be checked?")
blocked_question=${blocked_question%% *}
blocked_test=$("$root/bounty-trail" plan lab "$blocked_question" "Use a second approved account" "Compare invitations")
blocked_test=${blocked_test%% *}
"$root/bounty-trail" result lab "$blocked_test" blocked "No second number available"

"$root/bounty-trail" coverage lab | grep -q "1 checked"
"$root/bounty-trail" coverage lab | grep -q "1 blocked"
"$root/bounty-trail" handoff lab | grep -q "Only the demo host is in scope"
"$root/bounty-trail" handoff lab | grep -q "No second number available"
"$root/bounty-trail" export-json lab | python3 -m json.tool >/dev/null

"$root/bounty-trail" import-routes lab "$root/examples/routes.csv" demo.example.test |
    grep -q "Imported 2 routes"
"$root/bounty-trail" import-routes lab "$root/examples/routes.csv" demo.example.test |
    grep -q "Imported 0 routes"
"$root/bounty-trail" coverage lab | grep -q "observations: 4"
"$root/bounty-trail" handoff lab | grep -q "GET demo.example.test/api/users/{id}/exports"

if "$root/bounty-trail" result lab "$test_id" expected "duplicate" >/dev/null 2>&1; then
    echo "duplicate result was accepted" >&2
    exit 1
fi
if "$root/bounty-trail" init ../outside >/dev/null 2>&1; then
    echo "unsafe project name was accepted" >&2
    exit 1
fi

new_observation=$("$root/bounty-trail" observe lab "The settings page has a second route")
new_observation=${new_observation%% *}
new_question=$("$root/bounty-trail" ask lab "$new_observation" "Is the second route guarded?")
new_question=${new_question%% *}
high_work=$("$root/bounty-trail" queue lab "$blocked_question" 5 2 \
    "Check invitation permissions" "Requires two approved accounts")
high_work=${high_work%% *}
mid_work=$("$root/bounty-trail" queue lab "$new_question" 4 0 \
    "Review settings route" "No account setup required")
mid_work=${mid_work%% *}
low_work=$("$root/bounty-trail" queue lab "$question" 3 0 \
    "Review export evidence" "Close out existing notes")
low_work=${low_work%% *}

"$root/bounty-trail" backlog lab | grep -q "Check invitation permissions"
"$root/bounty-trail" backlog lab | grep -q "Review settings route"
if "$root/bounty-trail" queue lab "$new_question" 4 0 \
    "Review settings route" "Duplicate" >/dev/null 2>&1; then
    echo "duplicate work item was accepted" >&2
    exit 1
fi
if "$root/bounty-trail" queue lab "$new_question" 6 0 \
    "Invalid priority" "Outside the supported range" >/dev/null 2>&1; then
    echo "invalid priority was accepted" >&2
    exit 1
fi
invalid_utf8=$(printf 'bad\377scope')
if "$root/bounty-trail" scope lab "$invalid_utf8" >/dev/null 2>&1; then
    echo "invalid UTF-8 was accepted" >&2
    exit 1
fi
safe_note='A "quoted" \ path café'
"$root/bounty-trail" scope lab "$safe_note" >/dev/null

mid_assignment=$("$root/bounty-trail" dispatch lab worker_one 0)
mid_assignment=${mid_assignment%% *}
"$root/bounty-trail" packet lab "$mid_assignment" | python3 -c '
import json, sys
packet = json.load(sys.stdin)
assert packet["scope_enforced"] is False
assert packet["launches_agent"] is False
assert packet["assignment"]["id"] == int(sys.argv[1][1:])
assert packet["work"]["id"] == int(sys.argv[2][1:])
assert sys.argv[3] in packet["recorded_scope_notes_unverified"]
' "$mid_assignment" "$mid_work" "$safe_note"

"$root/bounty-trail" scope-import lab "$root/examples/scope-policy.csv" >/dev/null
"$root/bounty-trail" scope-rules lab | python3 -c '
import json, sys
policy = json.load(sys.stdin)
assert policy["policy_version"] == 1
assert policy["network_request_sent"] is False
assert len(policy["rules"]) == 2
assert {rule["effect"] for rule in policy["rules"]} == {"allow", "deny"}
assert all(rule["source"] == "Synthetic program brief" for rule in policy["rules"])
'
if "$root/bounty-trail" broker-budget lab "$mid_assignment" 1 1 >/dev/null 2>&1; then
    echo "broker budget was set without scope confirmation" >&2
    exit 1
fi
if "$root/bounty-trail" scope-confirm lab 1 "synthetic brief" 2020-01-01 >/dev/null 2>&1; then
    echo "expired scope confirmation was accepted" >&2
    exit 1
fi
if "$root/bounty-trail" scope-confirm lab 1 "synthetic brief" "$too_late" >/dev/null 2>&1; then
    echo "scope confirmation lasted more than seven days" >&2
    exit 1
fi
printf 'effect,origin,path_prefix,methods,source,reviewed_on,expires_on\nallow,https://short.example.test,/,GET,synthetic,%s,%s\n' \
    "$today" "$rule_until" > "$tmp/short-scope.csv"
"$root/bounty-trail" init short_review >/dev/null
"$root/bounty-trail" scope-import short_review "$tmp/short-scope.csv" >/dev/null
if "$root/bounty-trail" scope-confirm short_review 1 "synthetic brief" "$after_rule" >/dev/null 2>&1; then
    echo "scope confirmation outlasted its rules" >&2
    exit 1
fi
"$root/bounty-trail" scope-confirm lab 1 "synthetic brief" "$review_until" >/dev/null
"$root/bounty-trail" scope-confirm lab 1 "reviewed brief again" "$review_until" >/dev/null
"$root/bounty-trail" scope-status lab | python3 -c '
import json, sys
status = json.load(sys.stdin)
assert status["current"] is True
assert status["source_reference"] == "reviewed brief again"
'
"$root/bounty-trail" broker-budget lab "$mid_assignment" 1 1 >/dev/null
if "$root/bounty-trail" broker-budget lab "$mid_assignment" 2 2 >/dev/null 2>&1; then
    echo "broker budget could be reset on the same assignment" >&2
    exit 1
fi
"$root/bounty-trail" broker-simulate lab "$mid_assignment" worker_one 1 GET \
    'https://demo.example.test/api/list?token=synthetic' > "$tmp/broker.json"
python3 - "$tmp/broker.json" <<'PY'
import json, sys
result = json.load(open(sys.argv[1]))
assert result["allowed"] is True
assert result["fake_transport_called"] is True
assert result["network_request_sent"] is False
PY
if "$root/bounty-trail" broker-simulate lab "$mid_assignment" worker_one 1 GET \
    https://demo.example.test/api/again > "$tmp/broker-exhausted.json"; then
    echo "broker allowed a request after the budget was used" >&2
    exit 1
fi
python3 - "$tmp/broker-exhausted.json" <<'PY'
import json, sys
result = json.load(open(sys.argv[1]))
assert result["allowed"] is False
assert result["fake_transport_called"] is False
assert "budget" in result["reason"]
PY
for case in 'worker_two 1 GET https://demo.example.test/api/list' \
            'worker_one 0 GET https://demo.example.test/api/list' \
            'worker_one 1 GET https://demo.example.test/admin' \
            'worker_one 1 POST https://demo.example.test/api/list'; do
    if "$root/bounty-trail" broker-simulate lab "$mid_assignment" $case \
        > "$tmp/broker-denied.json"; then
        echo "broker allowed a denied action: $case" >&2
        exit 1
    fi
    python3 - "$tmp/broker-denied.json" <<'PY'
import json, sys
result = json.load(open(sys.argv[1]))
assert result["allowed"] is False
assert result["fake_transport_called"] is False
PY
done
python3 - <<'PY'
import sqlite3
db = sqlite3.connect('.data/lab.db')
rows = db.execute("SELECT allowed,target_without_query FROM broker_audit ORDER BY id").fetchall()
assert len(rows) == 6
assert sum(row[0] for row in rows) == 1
assert all('synthetic' not in row[1] for row in rows)
assert db.execute("SELECT used_requests FROM broker_limits").fetchone()[0] == 1
PY
"$root/bounty-trail" broker-audit lab "$mid_assignment" > "$tmp/broker-audit.json"
python3 - "$tmp/broker-audit.json" <<'PY'
import json, sys
records = json.load(open(sys.argv[1]))
assert len(records) == 6
assert sum(record['allowed'] for record in records) == 1
assert all('synthetic' not in record['target_without_query'] for record in records)
PY

if "$root/bounty-trail" dispatch lab worker_one 0 >/dev/null 2>&1; then
    echo "worker received a second active assignment" >&2
    exit 1
fi

low_assignment=$("$root/bounty-trail" dispatch lab worker_two 0)
low_assignment=${low_assignment%% *}
"$root/bounty-trail" packet lab "$low_assignment" | python3 -c '
import json, sys
packet = json.load(sys.stdin)
assert packet["work"]["id"] == int(sys.argv[1][1:])
' "$low_work"

"$root/bounty-trail" broker-budget lab "$low_assignment" 1 1 >/dev/null
"$root/bounty-trail" broker-simulate lab "$low_assignment" worker_two 1 GET \
    https://demo.example.test/api/one > "$tmp/parallel-one.json" &
first_pid=$!
"$root/bounty-trail" broker-simulate lab "$low_assignment" worker_two 1 GET \
    https://demo.example.test/api/two > "$tmp/parallel-two.json" &
second_pid=$!
if wait "$first_pid"; then first_status=0; else first_status=$?; fi
if wait "$second_pid"; then second_status=0; else second_status=$?; fi
python3 - "$tmp/parallel-one.json" "$tmp/parallel-two.json" \
    "$first_status" "$second_status" "$low_assignment" <<'PY'
import json, sqlite3, sys
results = [json.load(open(path)) for path in sys.argv[1:3]]
assert sorted(map(int, sys.argv[3:5])) == [0, 2]
assert sum(result['allowed'] for result in results) == 1
assert sum(result['fake_transport_called'] for result in results) == 1
db = sqlite3.connect('.data/lab.db')
assignment = int(sys.argv[5][1:])
assert db.execute('SELECT used_requests FROM broker_limits WHERE assignment_id=?',
                  (assignment,)).fetchone()[0] == 1
PY

"$root/bounty-trail" scope-import lab "$root/examples/scope-policy.csv" >/dev/null
if "$root/bounty-trail" scope-confirm lab 1 "synthetic brief" "$review_until" >/dev/null 2>&1; then
    echo "old scope version was confirmed" >&2
    exit 1
fi
"$root/bounty-trail" scope-confirm lab 2 "synthetic brief" "$review_until" >/dev/null
if "$root/bounty-trail" broker-simulate lab "$low_assignment" worker_two 1 GET \
    https://demo.example.test/api/after-update > "$tmp/stale-policy.json"; then
    echo "broker accepted an old policy version" >&2
    exit 1
fi
python3 - "$tmp/stale-policy.json" <<'PY'
import json, sys
assert 'policy version' in json.load(open(sys.argv[1]))['reason']
PY

if "$root/bounty-trail" finish lab "$mid_assignment" done \
    "No test recorded" >/dev/null 2>&1; then
    echo "untested question was marked done" >&2
    exit 1
fi
"$root/bounty-trail" finish lab "$low_assignment" done \
    "Existing result checked" "local note"
"$root/bounty-trail" finish lab "$mid_assignment" review \
    "Need to plan a test"
"$root/bounty-trail" requeue lab "$mid_work" "Ready for another pass"
retry_assignment=$("$root/bounty-trail" dispatch lab worker_three 0)
retry_assignment=${retry_assignment%% *}
"$root/bounty-trail" packet lab "$retry_assignment" | python3 -c '
import json, sys
packet = json.load(sys.stdin)
assert packet["work"]["id"] == int(sys.argv[1][1:])
' "$mid_work"
"$root/bounty-trail" broker-budget lab "$retry_assignment" 3 1 >/dev/null
"$root/bounty-trail" broker-simulate lab "$retry_assignment" worker_three 2 GET \
    https://demo.example.test/api/first > "$tmp/rate-first.json"
if "$root/bounty-trail" broker-simulate lab "$retry_assignment" worker_three 2 GET \
    https://demo.example.test/api/second > "$tmp/rate-denied.json"; then
    echo "broker exceeded the rolling rate limit" >&2
    exit 1
fi
python3 - "$tmp/rate-denied.json" "$retry_assignment" <<'PY'
import json, sqlite3, sys
assert json.load(open(sys.argv[1]))['reason'] == 'rate limit reached'
assignment = int(sys.argv[2][1:])
db = sqlite3.connect('.data/lab.db')
assert db.execute('SELECT used_requests FROM broker_limits WHERE assignment_id=?',
                  (assignment,)).fetchone()[0] == 1
db.execute('UPDATE broker_request_log SET sent_epoch=sent_epoch-61 '
           'WHERE assignment_id=?', (assignment,))
db.commit()
PY
"$root/bounty-trail" broker-simulate lab "$retry_assignment" worker_three 2 GET \
    https://demo.example.test/api/third > "$tmp/rate-third.json"
python3 - "$tmp/rate-third.json" "$retry_assignment" <<'PY'
import json, sqlite3, sys
assert json.load(open(sys.argv[1]))['allowed'] is True
assignment = int(sys.argv[2][1:])
db = sqlite3.connect('.data/lab.db')
assert db.execute('SELECT used_requests FROM broker_limits WHERE assignment_id=?',
                  (assignment,)).fetchone()[0] == 2
PY
"$root/bounty-trail" release lab "$retry_assignment" "Worker stopped"
if "$root/bounty-trail" broker-simulate lab "$retry_assignment" worker_three 2 GET \
    https://demo.example.test/api/after-release > "$tmp/released-worker.json"; then
    echo "broker allowed a released assignment" >&2
    exit 1
fi
python3 - "$tmp/released-worker.json" <<'PY'
import json, sys
result = json.load(open(sys.argv[1]))
assert result['allowed'] is False
assert result['reason'] == 'assignment is not active'
assert result['fake_transport_called'] is False
PY

high_assignment=$("$root/bounty-trail" dispatch lab worker_four 2)
high_assignment=${high_assignment%% *}
"$root/bounty-trail" packet lab "$high_assignment" | python3 -c '
import json, sys
packet = json.load(sys.stdin)
assert packet["work"]["id"] == int(sys.argv[1][1:])
' "$high_work"
"$root/bounty-trail" finish lab "$high_assignment" blocked \
    "Could not get another approved account"
"$root/bounty-trail" requeue lab "$high_work" "Account access changed"
"$root/bounty-trail" history lab "$high_work" | grep -qi "requeue"

python3 - <<'PY'
import sqlite3
db = sqlite3.connect('.data/lab.db')
assert db.execute("SELECT COUNT(*) FROM work_items WHERE state='ready'").fetchone()[0] == 2
assert db.execute("SELECT COUNT(*) FROM work_items WHERE state='done'").fetchone()[0] == 1
assert db.execute("SELECT COUNT(*) FROM assignments WHERE state='active'").fetchone()[0] == 0
assert db.execute("SELECT COUNT(*) FROM work_events").fetchone()[0] >= 10
PY

"$root/bounty-trail" init race
race_observation=$("$root/bounty-trail" observe race "One synthetic route")
race_observation=${race_observation%% *}
race_question=$("$root/bounty-trail" ask race "$race_observation" "Who gets this work?")
race_question=${race_question%% *}
"$root/bounty-trail" queue race "$race_question" 5 0 \
    "Check reservation" "Only one worker should get it" >/dev/null
"$root/bounty-trail" dispatch race worker_a 0 > "$tmp/dispatch_a.log" 2>&1 &
worker_a_pid=$!
"$root/bounty-trail" dispatch race worker_b 0 > "$tmp/dispatch_b.log" 2>&1 &
worker_b_pid=$!
if wait "$worker_a_pid"; then worker_a_status=0; else worker_a_status=1; fi
if wait "$worker_b_pid"; then worker_b_status=0; else worker_b_status=1; fi
test "$((worker_a_status + worker_b_status))" -eq 1
python3 - <<'PY'
import sqlite3
db = sqlite3.connect('.data/race.db')
assert db.execute("SELECT COUNT(*) FROM assignments WHERE state='active'").fetchone()[0] == 1
PY

python3 - <<'PY'
import sqlite3
db = sqlite3.connect('.data/oldformat.db')
db.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, parent INTEGER, status TEXT NOT NULL, text TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
db.execute("INSERT INTO items(id,kind,parent,status,text,detail) VALUES(1,'observation',NULL,'noted','Old route','manual')")
db.execute("INSERT INTO items(id,kind,parent,status,text,detail) VALUES(2,'question',1,'open','Does it need a session?','')")
db.commit()
PY
"$root/bounty-trail" backlog oldformat | grep -q "No work queued"
migrated_work=$("$root/bounty-trail" queue oldformat Q2 2 0 \
    "Check old route" "Migration check")
migrated_work=${migrated_work%% *}
"$root/bounty-trail" backlog oldformat | grep -q "$migrated_work"
python3 - <<'PY'
import sqlite3
db = sqlite3.connect('.data/oldformat.db')
assert db.execute("SELECT COUNT(*) FROM work_items").fetchone()[0] == 1
assert db.execute("SELECT COUNT(*) FROM work_events").fetchone()[0] == 1
PY

"$root/bounty-trail" init policy
if "$root/bounty-trail" scope-check policy GET https://app.example.test/api/status > "$tmp/no_policy.json"; then
    echo "scope check allowed a target without a policy" >&2
    exit 1
fi
python3 - "$tmp/no_policy.json" <<'PY'
import json, sys
assert json.load(open(sys.argv[1]))["allowed"] is False
PY

cat > "$tmp/scope.csv" <<'CSV'
effect,origin,path_prefix,methods,source,reviewed_on,expires_on
allow,https://app.example.test,/api,GET|POST,https://program.example.test/rules,2026-12-12,2099-12-31
allow,https://*.example.test,/public,GET,https://program.example.test/rules,2026-12-12,2099-12-31
deny,https://app.example.test,/api/admin,GET|POST,https://program.example.test/rules,2026-12-12,2099-12-31
CSV
"$root/bounty-trail" scope-import policy "$tmp/scope.csv"
python3 - <<'PY'
import sqlite3
db = sqlite3.connect('.data/policy.db')
assert db.execute("SELECT version FROM scope_policy_meta WHERE id=1").fetchone()[0] == 1
PY

scope_allowed() {
    "$root/bounty-trail" scope-check policy "$1" "$2" > "$tmp/scope-check.json"
    python3 - "$tmp/scope-check.json" <<'PY'
import json, sys
decision = json.load(open(sys.argv[1]))
assert decision["allowed"] is True
assert decision["rule"]["source"] == "https://program.example.test/rules"
assert decision["rule"]["reviewed_on"] == "2026-12-12"
PY
}

scope_denied() {
    if "$root/bounty-trail" scope-check policy "$1" "$2" > "$tmp/scope-check.json" 2> "$tmp/scope-check.err"; then
        echo "scope check allowed $1 $2" >&2
        exit 1
    else
        status=$?
    fi
    test "$status" -eq 2
    python3 - "$tmp/scope-check.json" <<'PY'
import json, sys
assert json.load(open(sys.argv[1]))["allowed"] is False
PY
}

scope_invalid() {
    if "$root/bounty-trail" scope-check policy "$1" "$2" >/dev/null 2>&1; then
        echo "scope check accepted a malformed target: $2" >&2
        exit 1
    fi
}

scope_allowed GET https://app.example.test/api/status
scope_allowed POST https://APP.EXAMPLE.TEST:443/api/status
scope_allowed GET https://sub.example.test/public/info
scope_denied GET https://app.example.test/api/admin/users
scope_denied GET https://app.example.test/api/ADMIN/users
python3 - "$tmp/scope-check.json" <<'PY'
import json, sys
decision = json.load(open(sys.argv[1]))
assert decision["rule"]["effect"] == "deny"
assert decision["rule"]["source"] == "https://program.example.test/rules"
assert decision["rule"]["expires_on"] == "2099-12-31"
PY
scope_denied GET https://app.example.test/apix
scope_denied GET https://example.test/public/info
scope_denied GET https://notexample.test/public/info
scope_denied GET https://app.example.test:444/api/status
scope_denied DELETE https://app.example.test/api/status
scope_denied GET http://app.example.test/api/status
scope_invalid GET https://app.example.test/api/../admin
scope_invalid GET https://app.example.test/api/%2e%2e/admin
scope_invalid GET https://app.example.test/api/%2fadmin
scope_invalid GET https://app.example.test/api/%61dmin

cat > "$tmp/invalid-scope.csv" <<'CSV'
effect,origin,path_prefix,methods,source,reviewed_on,expires_on
allow,https://new.example.test,/,GET,https://program.example.test/rules,2026-12-12,2099-12-31
maybe,https://bad.example.test,/,GET,https://program.example.test/rules,2026-12-12,2099-12-31
CSV
if "$root/bounty-trail" scope-import policy "$tmp/invalid-scope.csv" >/dev/null 2>&1; then
    echo "malformed policy replaced the last valid one" >&2
    exit 1
fi
scope_allowed GET https://app.example.test/api/status
scope_denied GET https://new.example.test/
python3 - <<'PY'
import sqlite3
db = sqlite3.connect('.data/policy.db')
assert db.execute("SELECT version FROM scope_policy_meta WHERE id=1").fetchone()[0] == 1
PY

printf 'effect,origin,path_prefix,methods,source,reviewed_on,expires_on\nallow,https://examp\rle.test,/,GET,synthetic,2026-12-12,2099-12-31\n' > "$tmp/cr-scope.csv"
if "$root/bounty-trail" scope-import policy "$tmp/cr-scope.csv" >/dev/null 2>&1; then
    echo "embedded CR was silently removed from a policy" >&2
    exit 1
fi
scope_allowed GET https://app.example.test/api/status

cat > "$tmp/expired-scope.csv" <<'CSV'
effect,origin,path_prefix,methods,source,reviewed_on,expires_on
allow,https://old.example.test,/,GET,https://program.example.test/rules,2020-01-01,2020-01-02
CSV
if "$root/bounty-trail" scope-import policy "$tmp/expired-scope.csv" >/dev/null 2>&1; then
    scope_denied GET https://old.example.test/
else
    scope_allowed GET https://app.example.test/api/status
fi

asset_id=$("$root/bounty-trail" asset-add policy repository https://code.example.test/project "manual note")
case "$asset_id" in X*) ;; *) echo "asset ID collided with assignment IDs" >&2; exit 1 ;; esac
"$root/bounty-trail" asset-add policy repository https://code.example.test/project "manual note" >/dev/null
"$root/bounty-trail" asset-add policy repository https://code.example.test/project "second source" >/dev/null
test "$("$root/bounty-trail" assets policy | grep -c 'https://code.example.test/project')" -eq 1
"$root/bounty-trail" assets policy | grep -q 'manual note; second source'
python3 - <<'PY'
import sqlite3
db = sqlite3.connect('.data/policy.db')
assert db.execute("SELECT COUNT(*) FROM asset_sources").fetchone()[0] == 2
PY
"$root/bounty-trail" assets policy | grep -q 'observed'
"$root/bounty-trail" import-routes policy "$root/examples/routes.csv" demo.example.test >/dev/null
"$root/bounty-trail" assets policy | grep -q 'demo.example.test/api/users'
scope_denied GET https://code.example.test/project

mkdir -p .data
printf '# legacy\n\n## Observations\n\n- An old note\n' > .data/legacy.md
"$root/bounty-trail" init legacy | grep -q "imported 1 legacy notes"
"$root/bounty-trail" export-json legacy | grep -q "An old note"
test -f .data/legacy.md

"$root/bounty-trail" candidates lab | python3 -c '
import json, sys
report = json.load(sys.stdin)
assert report == {"verified_findings": False, "candidates": []}
'
candidate_observation=$("$root/bounty-trail" observe lab "Synthetic page behaved differently")
candidate_observation=${candidate_observation%% *}
candidate_question=$("$root/bounty-trail" ask lab "$candidate_observation" "Does the difference persist?")
candidate_question=${candidate_question%% *}
candidate_test=$("$root/bounty-trail" plan lab "$candidate_question" "Repeat the check" "Same response")
candidate_test=${candidate_test%% *}
"$root/bounty-trail" result lab "$candidate_test" unexpected "Different response" "notes/local.txt" >/dev/null
"$root/bounty-trail" candidates lab | python3 -c '
import json, sys
report = json.load(sys.stdin)
assert report["verified_findings"] is False
assert len(report["candidates"]) == 1
item = report["candidates"][0]
assert item["observation"] == "Synthetic page behaved differently"
assert item["question"] == "Does the difference persist?"
assert item["test"] == "Repeat the check"
assert item["expected"] == "Same response"
assert item["note"] == "Different response"
assert item["evidence"] == "notes/local.txt"
'

echo "Bounty Trail smoke tests passed"
