#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"

"$root/bounty-trail" init batch >/dev/null
"$root/bounty-trail" scope-import batch "$root/examples/scope-policy.csv" >/dev/null
cat > requests.csv <<'CSV'
method,url
GET,https://demo.example.test/api/list?token=synthetic
HEAD,https://demo.example.test/admin
GET,https://other.example.test/api/list
GET,https://demo.example.test/api/%2e%2e/admin
CSV
if "$root/bounty-trail" scope-batch batch requests.csv > decisions.json; then
    echo "scope batch allowed a denied request" >&2
    exit 1
else
    status=$?
    test "$status" -eq 2
fi
python3 - <<'PY'
import json
text = open('decisions.json').read()
assert 'synthetic' not in text
data = json.loads(text)
assert data['offline_only'] is True
assert data['policy_version'] == 1
rows = data['decisions']
assert [row['row'] for row in rows] == [2, 3, 4, 5]
assert [row['allowed'] for row in rows] == [True, False, False, False]
assert rows[0]['target_without_query'] == 'https://demo.example.test:443/api/list'
assert rows[3]['target_without_query'] == '<invalid>'
PY
cat > allowed.csv <<'CSV'
method,url
GET,https://demo.example.test/api/list
HEAD,https://demo.example.test/api/other
CSV
"$root/bounty-trail" scope-batch batch allowed.csv > allowed.json
python3 - <<'PY'
import json
assert all(row['allowed'] for row in json.load(open('allowed.json'))['decisions'])
PY
