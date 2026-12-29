# Bounty Trail

I've been looking into agentic swarms for security research, especially frameworks like [ARTEX](https://github.com/BaaRai/ARTEX). The part that interested me most was how one agent's observation can give another agent a specific direction to follow. I wanted to try building that shared record on a smaller scale and see whether it makes research less scattered.

Bounty Trail is a local C++ tool for keeping that trail. An observation can lead to a question, a question can have a planned test, and the test can have a result. I can also leave a test marked blocked or inconclusive. That matters when I can't set up another account or when I haven't actually proved anything yet. I wanted a small backlog too, so I could decide what to check next and pass a specific question to a worker without losing its context.

This is a small implementation inspired by ARTEX's approach to tracking work. It isn't an ARTEX fork, an autonomous swarm, or a vulnerability scanner.

## Build and try it

I use C++17, SQLite, and libcurl. On my Mac, I can build and run the tests with:

~~~sh
make
make test
~~~

This is a made-up example. I use the IDs printed by `observe`, `ask`, `queue`, `dispatch`, and `plan` in later commands:

~~~sh
./bounty-trail init demo
./bounty-trail scope demo "Only the demo host is in scope"
./bounty-trail observe demo "The export page calls a separate API route" "manual browsing"
./bounty-trail ask demo O2 "Does the export require a session?"
./bounty-trail queue demo Q3 4 0 "Check signed-out access" "The export route may expose data"
./bounty-trail backlog demo
./bounty-trail dispatch demo researcher 0
./bounty-trail packet demo A1
./bounty-trail plan demo Q3 "Compare normal and signed-out access" "Signed-out access is denied"
./bounty-trail result demo T4 expected "The signed-out request was denied"
./bounty-trail finish demo A1 done "Signed-out access was denied" "local test notes"
./bounty-trail coverage demo
./bounty-trail handoff demo
~~~

Expected means the test behaved as expected. The other result labels are unexpected, blocked, and inconclusive. An unexpected result is a lead to investigate, not a confirmed vulnerability.

The handoff view lists open questions, their source observations, planned tests, and observations that still have no question attached. The JSON export prints the same records in a format another tool or agent can read:

~~~sh
./bounty-trail export-json demo
~~~

## Backlog and handoffs

I give each backlog item a priority from 1 to 5, the number of accounts it needs (0 to 2), a task, and a reason for trying it. The dispatcher picks the highest-priority ready item that fits the worker's available account count. Those account numbers are estimates I enter, not accounts the tool checks or reserves. It reserves the work item in SQLite, so another dispatch won't hand out the same work at the same time. `packet` prints its question, source observation, existing tests and results, and recorded scope notes as JSON. Those notes are context, not verified permission.

`candidates <program>` gives me a JSON list of unexpected results with the test, question, and observation behind each one. I still have to verify and triage them before calling any of them a finding.

If I've linked the source observation to an asset, the handoff packet includes that asset as unverified context. I use `finish` to mark an assignment `done`, `review`, or `blocked`. `done` only works after the question has a checked test result. It's still a status I enter myself; the tool doesn't prove that the result covers every detail of the task. If I need to stop while an assignment is still active, `release <program> <A-id> <reason>` puts it back in the ready backlog. I can also revisit finished or blocked work with `requeue`, and `history` shows what happened to the item:

~~~sh
./bounty-trail requeue demo W1 "Want to try a different path"
./bounty-trail history demo W1
~~~

## Scope and observed assets

I don't want a route I saw in a browser capture to turn into permission to test it. `scope-import` loads a CSV I put together from a program's brief. Each row has an allow or deny decision, an origin, a path prefix, the methods, the source I checked, and review and expiration dates. The example is made up:

~~~sh
./bounty-trail scope-import demo examples/scope-policy.csv
./bounty-trail scope-rules demo
./bounty-trail scope-check demo GET https://demo.example.test/api/users/123/exports
./bounty-trail scope-batch demo examples/requests.csv
review_until=$(python3 -c 'from datetime import date,timedelta; print(date.today()+timedelta(days=7))')
./bounty-trail scope-confirm demo 1 "synthetic brief" "$review_until"
./bounty-trail scope-status demo
~~~

`scope-rules` shows the policy I imported. `scope-check` prints a JSON decision and never sends the request. `scope-batch` reads up to 1,000 method and URL pairs from a CSV and shows all their decisions in one JSON response. It leaves query strings out of that output. Malformed URLs get denied JSON too. A matched rule includes its source and review dates in the single check, and the policy version goes up with each successful import. A failed import leaves the previous version in place. A matching deny rule takes priority. A missing or expired policy or an unknown target gets denied. I still have to review the actual program brief myself before importing a real policy, since the CSV is only as accurate as what I put in it.

`scope-confirm` records that I reviewed a specific imported policy version against the brief reference I entered. I have to set its expiry within seven days and no later than any rule expiry. The simulated broker requires a current confirmation before I can set a budget or write a worker packet, and it checks the confirmation again for every action. Reimporting the rules creates a new version that I have to review again. This is a record of my review, not a check that the brief itself is accurate or still current online.

`scope-status` shows the current policy version, how many rules I imported, and whether my review is still current. I can run `scope-confirm` again after reviewing the same version to update its reference or expiry.

For now, I reject encoded paths and treat case variants of excluded paths as excluded too. That can block a valid route, but it avoids assuming every server handles path casing and encoding the same way.

The asset list is separate from that policy. HAR Route Map imports add routes I've observed, and I can add another lead myself:

~~~sh
./bounty-trail asset-add demo repository example/test-repo "manual research"
./bounty-trail assets demo
./bounty-trail asset-link demo X1 O2
./bounty-trail asset-map demo
./bounty-trail asset-gaps demo
~~~

An observed asset isn't automatically approved to test. The list gives me a place to track leads beyond browser routes, including repositories and other things I find later. Adding the same kind and locator again updates `last_seen` and keeps each source I entered. I can link an asset to an observation, then `asset-map` shows the questions, tests, and results that grew out of it. `asset-gaps` shows where that record stops: no observation, no question, no test plan, or a test without a result. It also flags blocked, inconclusive, and unexpected results for follow-up. These JSON views help me review my notes; neither one grants permission to test a target.

## Routes from HAR Route Map

My [HAR Route Map](https://github.com/quintupleruffle/har-route-map) project can produce a CSV of routes observed in a browser capture. Bounty Trail imports routes for one exact host at a time:

~~~sh
./bounty-trail import-routes demo examples/routes.csv demo.example.test
~~~

Importing the same CSV twice won't duplicate those route observations. Imported routes also show up in `assets` and link to their observations in `asset-map`. A route or ID-like path is still just a starting point for research; it doesn't establish a security issue.

## Local data and limits

Project records live in `.data/<name>.db`, which Git ignores. The tool sets `.data` to owner-only access and the database to owner read/write when it opens it. An older `.data/<name>.md` journal is left in place; running `init` for that name imports its notes into the new database. The older `scope` command only records a note; `scope-check` reads the structured policy instead. The dispatcher doesn't start an agent or send network requests. The offline checker still isn't a live network gate. I need to put it in front of every request and redirect, with network controls behind it, before using agents for live testing.

The database can hold sensitive research notes. Handoff, candidates, and JSON export print those notes to standard output, so their output needs the same care as the database. The public repository contains code and synthetic examples only.

## Broker and worker sandbox (in progress)

I started connecting the scope rules to an action broker. `broker-simulate` checks that an assignment is active, the worker owns it, the policy version matches, and a GET or HEAD request fits the scope rules. It writes the decision to an audit table before calling a fake transport. The URL query stays out of that audit record. This is still a simulation: it sends no request and does not launch an agent.

I set a one-time request limit for an active assignment with `broker-budget <program> <A-id> <max-requests> <per-minute>`. The per-minute check looks at the last 60 seconds of simulated requests. The simulation reads the current assignment, policy, and remaining budget together under a SQLite write lock. Denied actions are logged but do not use the budget. If the policy changes or either limit runs out, the action is denied. An assignment cannot reset its budget with the same command.

`broker-audit <program> <A-id>` prints the decisions as JSON, without URL query strings. Releasing an assignment blocks its next proposed action because the broker checks the assignment again each time.

`broker-status <program> <A-id>` shows the assignment state, request counts, rate limit, policy version, worker report count, and whether its capability was revoked. Its `worker_setup_ready` value also checks the current review, rules, budget, and private packet and token files, with reasons when something is missing. It does not print the token. This is a setup snapshot, not proof that a container is isolated or permission for a particular URL.

`broker-revoke <program> <A-id> <reason>` disables that assignment's socket capability for future actions. The reason goes into the local work history. This is a stop for new broker actions; there is no running network request to interrupt in the current simulation.

I also started a one-action local socket server with `broker-serve-once <program>`. After setting a budget, `broker-packet <program> <A-id>` writes the task, question, source observation, earlier tests, reviewed scope rules, supported methods, and request limits under `.data/packets`. It puts a separate random capability under `.data/capabilities`; the task packet does not contain the token. The packet marks recorded content as untrusted. Its scope and budget values are a snapshot, since the broker checks the current values again for every action. `bounty-trail-worker` reads the private capability file, sends the proposed GET or HEAD action over the Unix socket, and prints the broker's JSON decision without printing the token. The broker checks the token against the current assignment. Malformed socket requests are logged without saving their raw content. The socket is restricted to my local user and removed when that one action finishes. A token only proves the request came from someone holding that private file; the actual worker process and container are not verified yet. There is no real HTTP transport behind it.

`broker-serve <program> <max-actions> [idle-seconds]` keeps that socket open for several proposals, up to 100. It checks the assignment, capability, policy, and budget again for each one. Denied proposals count toward the server's action limit but do not spend the request budget. The server closes after the limit or an idle period; that period is 60 seconds by default and can be set as high as 300. This is still a local simulation with no HTTP requests.

I started a separate read-only HTTP transport in `http_transport.cpp`. It accepts GET and HEAD, resolves and pins a public IPv4 address, checks the socket destination before connecting, refuses redirects and proxies, checks TLS, and caps response size and time. It doesn't support IPv6, cookies, or login flows yet. It is not connected to `broker-serve` either. I want to test its behavior with a controlled server and check the container boundary before letting a worker use it.

A worker can also send a short note with `bounty-trail-worker report <A-id> <worker> <policy-version> <note>`. The broker checks the assignment, worker, policy version, and private capability before storing it. I can read those notes with `broker-reports <program> <A-id>`. Reports are capped at 50 per assignment, use no request budget, and do not become findings or test results on their own. The notes may contain sensitive research, so I treat the output like the local database.

After I review a worker note, `report-promote <program> <P-id> <reviewed-observation>` adds my own wording as a new observation and keeps the link to the original report. It carries over the source observation's asset links so I can ask a new question and hand it to another worker. The raw worker note stays in the report list; promotion does not claim that it is a vulnerability.

The worker launcher in `sandbox/run-worker.sh` is also a starting point. It requires a pinned Docker image, a task packet, its matching capability file, and a local broker socket. It checks that the data directories and those three files are owned by my local user and have private permissions. Its Docker command uses no network interface, a read-only root filesystem, limited resources, and only those three mounts. It also uses `--pull=never`, so the launcher cannot download an image. It uses my non-root user ID so the worker can read the owner-only packet and token and connect to the owner-only socket. The worker image is not built yet, and I haven't validated a real container run. The synthetic launcher test only checks the command it would run.
