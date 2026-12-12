#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"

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
"$root/bounty-trail" release lab "$retry_assignment" "Worker stopped"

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

mkdir -p .data
printf '# legacy\n\n## Observations\n\n- An old note\n' > .data/legacy.md
"$root/bounty-trail" init legacy | grep -q "imported 1 legacy notes"
"$root/bounty-trail" export-json legacy | grep -q "An old note"
test -f .data/legacy.md

echo "Bounty Trail smoke tests passed"
