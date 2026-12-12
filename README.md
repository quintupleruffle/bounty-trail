# Bounty Trail

I've been looking into agentic swarms for security research, especially frameworks like [ARTEX](https://github.com/BaaRai/ARTEX). The part that interested me most was how one agent's observation can give another agent a specific direction to follow. I wanted to try building that shared record on a smaller scale and see whether it makes research less scattered.

Bounty Trail is a local C++ tool for keeping that trail. An observation can lead to a question, a question can have a planned test, and the test can have a result. I can also leave a test marked blocked or inconclusive. That matters when I can't set up another account or when I haven't actually proved anything yet. I wanted a small backlog too, so I could decide what to check next and pass a specific question to a worker without losing its context.

This is a small implementation inspired by ARTEX's approach to tracking work. It isn't an ARTEX fork, an autonomous swarm, or a vulnerability scanner.

## Build and try it

I use C++17 and SQLite. On my Mac, I can build and run the tests with:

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

I use `finish` to mark an assignment `done`, `review`, or `blocked`. `done` only works after the question has a checked test result. It's still a status I enter myself; the tool doesn't prove that the result covers every detail of the task. If I need to stop while an assignment is still active, `release <program> <A-id> <reason>` puts it back in the ready backlog. I can also revisit finished or blocked work with `requeue`, and `history` shows what happened to the item:

~~~sh
./bounty-trail requeue demo W1 "Want to try a different path"
./bounty-trail history demo W1
~~~

## Routes from HAR Route Map

My [HAR Route Map](https://github.com/quintupleruffle/har-route-map) project can produce a CSV of routes observed in a browser capture. Bounty Trail imports routes for one exact host at a time:

~~~sh
./bounty-trail import-routes demo examples/routes.csv demo.example.test
~~~

Importing the same CSV twice won't duplicate those route observations. A route or ID-like path is still just a starting point for research; it doesn't establish a security issue.

## Local data and limits

Project records live in `.data/<name>.db`, which Git ignores. An older `.data/<name>.md` journal is left in place; running `init` for that name imports its notes into the new database. The `scope` command records a rule or policy note, but it does not enforce scope for other tools. The dispatcher doesn't start an agent or send network requests either. I still need a real scope check before using this for live testing.

The database can hold sensitive research notes. Handoff and JSON export print those notes to standard output, so their output needs the same care as the database. The public repository contains code and synthetic examples only.
