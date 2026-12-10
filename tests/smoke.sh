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

mkdir -p .data
printf '# legacy\n\n## Observations\n\n- An old note\n' > .data/legacy.md
"$root/bounty-trail" init legacy | grep -q "imported 1 legacy notes"
"$root/bounty-trail" export-json legacy | grep -q "An old note"
test -f .data/legacy.md

echo "Bounty Trail smoke tests passed"
