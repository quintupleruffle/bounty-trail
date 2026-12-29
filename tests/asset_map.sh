#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"

"$root/bounty-trail" init old >/dev/null
python3 - <<'PY'
import sqlite3
db = sqlite3.connect('.data/old.db')
db.execute('DROP TABLE asset_observations')
db.execute('DROP TABLE scope_confirmations')
db.execute('DROP TABLE report_promotions')
db.execute('DROP TABLE worker_reports')
db.commit()
PY
"$root/bounty-trail" asset-map old > "$tmp/old-map.json"
python3 - <<'PY'
import json, sqlite3
assert json.load(open('old-map.json'))['assets'] == []
db = sqlite3.connect('.data/old.db')
assert db.execute("SELECT COUNT(*) FROM sqlite_master "
                  "WHERE name='asset_observations'").fetchone()[0] == 1
assert db.execute("SELECT COUNT(*) FROM sqlite_master "
                  "WHERE name='scope_confirmations'").fetchone()[0] == 1
assert db.execute("SELECT COUNT(*) FROM sqlite_master "
                  "WHERE name='worker_reports'").fetchone()[0] == 1
assert db.execute("SELECT COUNT(*) FROM sqlite_master "
                  "WHERE name='report_promotions'").fetchone()[0] == 1
PY

"$root/bounty-trail" init map >/dev/null
observation=$("$root/bounty-trail" observe map "The repository documents an export route")
observation=${observation%% *}
question=$("$root/bounty-trail" ask map "$observation" "What does the route return?")
question=${question%% *}
test_id=$("$root/bounty-trail" plan map "$question" "Read the docs" "A response format is documented")
test_id=${test_id%% *}
"$root/bounty-trail" result map "$test_id" expected "The docs describe JSON" >/dev/null
asset=$("$root/bounty-trail" asset-add map repository example/repo "manual research")
asset=${asset%% *}
"$root/bounty-trail" asset-link map "$asset" "$observation" >/dev/null
"$root/bounty-trail" asset-link map "$asset" "$observation" >/dev/null
"$root/bounty-trail" queue map "$question" 3 0 "Read the docs" "Synthetic test" >/dev/null
assignment=$("$root/bounty-trail" dispatch map worker_one 0)
assignment=${assignment%% *}
"$root/bounty-trail" packet map "$assignment" > "$tmp/assignment.json"
"$root/bounty-trail" scope-import map "$root/examples/scope-policy.csv" >/dev/null
review_until=$(python3 -c 'from datetime import date,timedelta; print(date.today()+timedelta(days=7))')
"$root/bounty-trail" scope-confirm map 1 "synthetic brief" "$review_until" >/dev/null
"$root/bounty-trail" broker-budget map "$assignment" 1 1 >/dev/null
"$root/bounty-trail" broker-packet map "$assignment" >/dev/null
if "$root/bounty-trail" asset-link map "$asset" "$question" >/dev/null 2>&1; then
    echo "asset link accepted a question as an observation" >&2
    exit 1
fi
if "$root/bounty-trail" asset-link map X9999 "$observation" >/dev/null 2>&1; then
    echo "asset link accepted an unknown asset" >&2
    exit 1
fi

"$root/bounty-trail" import-routes map "$root/examples/routes.csv" demo.example.test >/dev/null
"$root/bounty-trail" import-routes map "$root/examples/routes.csv" demo.example.test >/dev/null
"$root/bounty-trail" asset-add map host host.example.test "manual research" >/dev/null
open_observation=$("$root/bounty-trail" observe map "A separate document mentions a setting")
open_observation=${open_observation%% *}
open_question=$("$root/bounty-trail" ask map "$open_observation" "What does it control?")
open_question=${open_question%% *}
open_asset=$("$root/bounty-trail" asset-add map other setting "manual research")
open_asset=${open_asset%% *}
"$root/bounty-trail" asset-link map "$open_asset" "$open_observation" >/dev/null
pending_observation=$("$root/bounty-trail" observe map "A guide shows a second route")
pending_observation=${pending_observation%% *}
pending_question=$("$root/bounty-trail" ask map "$pending_observation" "Is the guide current?")
pending_question=${pending_question%% *}
"$root/bounty-trail" plan map "$pending_question" "Compare the docs" "The route is documented" >/dev/null
pending_asset=$("$root/bounty-trail" asset-add map other guide "manual research")
pending_asset=${pending_asset%% *}
"$root/bounty-trail" asset-link map "$pending_asset" "$pending_observation" >/dev/null
followup_observation=$("$root/bounty-trail" observe map "A note mentions a third route")
followup_observation=${followup_observation%% *}
followup_question=$("$root/bounty-trail" ask map "$followup_observation" "Is the note current?")
followup_question=${followup_question%% *}
followup_test=$("$root/bounty-trail" plan map "$followup_question" "Check the docs" "The route is documented")
followup_test=${followup_test%% *}
"$root/bounty-trail" result map "$followup_test" inconclusive "The docs are unclear" >/dev/null
followup_asset=$("$root/bounty-trail" asset-add map other note "manual research")
followup_asset=${followup_asset%% *}
"$root/bounty-trail" asset-link map "$followup_asset" "$followup_observation" >/dev/null
"$root/bounty-trail" asset-map map > "$tmp/map.json"
"$root/bounty-trail" asset-gaps map > "$tmp/gaps.json"
python3 - "$tmp/map.json" "$asset" "$observation" "$question" "$test_id" \
    "$tmp/assignment.json" "$assignment" "$tmp/gaps.json" <<'PY'
import json, sqlite3, sys
data = json.load(open(sys.argv[1]))
assert data['scope_authorized_by_map'] is False
repo = next(asset for asset in data['assets'] if asset['id'] == int(sys.argv[2][1:]))
assert repo['kind'] == 'repository'
assert repo['locator'] == 'example/repo'
assert repo['sources'] == ['manual research']
assert len(repo['observations']) == 1
observation = repo['observations'][0]
assert observation['id'] == int(sys.argv[3][1:])
question = observation['questions'][0]
assert question['id'] == int(sys.argv[4][1:])
assert question['state'] == 'checked'
assert question['tests'][0]['id'] == int(sys.argv[5][1:])
assert question['tests'][0]['result']['status'] == 'expected'
routes = [asset for asset in data['assets'] if asset['kind'] == 'route']
assert len(routes) == 2
assert all(len(route['observations']) == 1 for route in routes)
gaps = json.load(open(sys.argv[8]))
assert gaps['scope_authorized_by_gaps'] is False
by_locator = {asset['locator']: asset['gap'] for asset in gaps['assets']}
assert 'example/repo' not in by_locator
assert by_locator['host.example.test'] == 'observation_needed'
assert by_locator['setting'] == 'test_plan_needed'
assert by_locator['guide'] == 'result_needed'
assert by_locator['note'] == 'followup_needed'
assert all(asset['gap'] == 'question_needed' for asset in gaps['assets']
           if asset['kind'] == 'route')
packet = json.load(open(sys.argv[6]))
assert packet['observed_assets_unverified'] == [
    {'id': int(sys.argv[2][1:]), 'kind': 'repository', 'locator': 'example/repo'}
]
private_packet = json.load(open('.data/packets/map-' + sys.argv[7] + '.json'))
assert private_packet['observed_assets_unverified'] == packet['observed_assets_unverified']
assert private_packet['offline_only'] is True
assert private_packet['recorded_content_untrusted'] is True
assert private_packet['scope_rules_guidance_only'] is True
assert private_packet['question'] == {
    'id': int(sys.argv[4][1:]), 'text': 'What does the route return?'
}
assert private_packet['observation']['id'] == int(sys.argv[3][1:])
assert private_packet['observation']['text'] == 'The repository documents an export route'
assert private_packet['tests'][0]['id'] == int(sys.argv[5][1:])
assert private_packet['tests'][0]['result']['status'] == 'expected'
assert private_packet['policy_version'] == 1
assert private_packet['broker_supported_methods'] == ['GET', 'HEAD']
assert private_packet['request_budget'] == {
    'max_requests': 1, 'used_requests': 0, 'per_minute': 1
}
assert {rule['effect'] for rule in private_packet['scope_rules']} == {'allow', 'deny'}
db = sqlite3.connect('.data/map.db')
assert db.execute('SELECT COUNT(*) FROM asset_observations').fetchone()[0] == 6
PY
