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

`scope-confirm` records that I reviewed a specific imported policy version against the brief reference I entered. I have to set its expiry within seven days and no later than any rule expiry. The broker requires a current confirmation before I can set a budget or write a worker packet, and it checks the confirmation again for every action. Reimporting the rules creates a new version that I have to review again. This is a record of my review, not a check that the brief itself is accurate or still current online.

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

Project records live in `.data/<name>.db`, which Git ignores. The tool sets `.data` to owner-only access and the database to owner read/write when it opens it. An older `.data/<name>.md` journal is left in place; running `init` for that name imports its notes into the new database. The older `scope` command only records a note; `scope-check` reads the structured policy instead. The dispatcher doesn't start an agent or send network requests. `broker-serve-live` checks requests it receives against the current policy, but a host-side agent with independent tools could still bypass it. My constrained worker and model adapter below narrow that tool surface; a reviewed program policy and live pilot are still outstanding.

The database can hold sensitive research notes. Handoff, candidates, and JSON export print those notes to standard output, so their output needs the same care as the database. The public repository contains code and synthetic examples only.

## Broker and worker sandbox (in progress)

I started connecting the scope rules to an action broker. `broker-simulate` checks that an assignment is active, the worker owns it, the policy version matches, and a GET or HEAD request fits the scope rules. It writes the decision to an audit table before calling a fake transport. The URL query stays out of that audit record. This is still a simulation: it sends no request and does not launch an agent.

I set a one-time request limit for an active assignment with `broker-budget <program> <A-id> <max-requests> <per-minute>`. The per-minute check looks at the last 60 seconds of authorized attempts. The broker reads the current assignment, policy, and remaining budget together under a SQLite write lock. Denied actions are logged but do not use the budget. If the policy changes or either limit runs out, the action is denied. An assignment cannot reset its budget with the same command.

`broker-audit <program> <A-id>` prints decisions and transport outcomes as JSON, without URL query strings or response bodies. Releasing an assignment blocks its next proposed action because the broker checks the assignment again each time.

`broker-status <program> <A-id>` shows the assignment state, request counts, rate limit, policy version, worker report count, and whether its capability was revoked. Its `worker_setup_ready` value also checks the current review, rules, budget, and private packet and token files, with reasons when something is missing. It does not print the token. This is a setup snapshot, not proof that a container is isolated or permission for a particular URL.

`broker-revoke <program> <A-id> <reason>` disables both of that assignment's capability types for future actions. The reason goes into the local work history. It does not interrupt a request that is already running.

I also started a one-action local socket server with `broker-serve-once <program>`. After setting a budget, `broker-packet <program> <A-id>` writes the task, question, source observation, earlier tests, reviewed scope rules, supported methods, and request limits under `.data/packets`. It puts a separate random capability under `.data/capabilities`; the task packet does not contain the token. The packet marks recorded content as untrusted. Its scope and budget values are a snapshot, since the broker checks the current values again for every action. `bounty-trail-worker` reads the private capability file, sends the proposed GET or HEAD action over the Unix socket, and prints the broker's JSON decision without printing the token. The broker checks the token against the current assignment. Malformed socket requests are logged without saving their raw content. The socket is restricted to my local user and removed when that one action finishes. A token only proves the request came from someone holding that private file; the actual worker process and container are not verified yet.

`broker-serve <program> <max-actions> [idle-seconds]` keeps that socket open for several proposals, up to 100. It checks the assignment, capability, policy, and budget again for each one. Denied proposals count toward the server's action limit but do not spend the request budget. The server closes after the limit or an idle period; that period is 60 seconds by default and can be set as high as 300. This is still a local simulation with no HTTP requests.

I started a separate read-only HTTP transport in `http_transport.cpp`. It accepts GET and HEAD, resolves and pins a public IPv4 address, checks the socket destination before connecting, refuses redirects and proxies, checks TLS, and caps response size and libcurl transfer time. The synchronous DNS lookup happens before that transfer deadline; there is no deadline covering the entire request yet. A larger response keeps a bounded preview and marks it as truncated. It doesn't support IPv6, cookies, or login flows yet.

`broker-serve-live <program> <max-actions> [idle-seconds]` is the separate live path. In addition to the assignment, scope, review, and budget checks, it requires an explicitly issued live authorization and its separate token. Unmarked requests and simulated-only requests cannot invoke live transport. The worker gets the status and up to 4 KB of the response as base64; the database records the outcome without storing the body. A failed transport still uses one budget slot because I cannot always tell whether the request reached the server. I tested GET, HEAD, redirects, response limits, and proxy settings with a local HTTP fixture, and tested that live mode rejects a private address before HTTP. I have not sent a bounty request.

A worker can also send a short note with `bounty-trail-worker report <A-id> <worker> <policy-version> <note>`. The broker checks the assignment, worker, policy version, and private capability before storing it. I can read those notes with `broker-reports <program> <A-id>`. Reports are capped at 50 per assignment, use no request budget, and do not become findings or test results on their own. The notes may contain sensitive research, so I treat the output like the local database.

After I review a worker note, `report-promote <program> <P-id> <reviewed-observation>` adds my own wording as a new observation and keeps the link to the original report. It carries over the source observation's asset links so I can ask a new question and hand it to another worker. The raw worker note stays in the report list; promotion does not claim that it is a vulnerability.

The worker launcher in `sandbox/run-worker.sh` is also a starting point. It requires a pinned Docker image or local image ID, a task packet, its matching capability file, and a local broker socket. It checks that the data directories and those files are owned by my local user and have private permissions. Its Docker command uses no network interface, a read-only root filesystem, limited resources, and three mounts: the packet, the capability, and a dedicated directory containing the socket. That directory mount keeps the database and other programs' files out of the container. It also uses `--pull=never`, so the launcher cannot download an image while running. It uses my non-root user ID so the worker can read the private files and connect to the socket.

I tested those mounts with `make test-docker` on Docker Desktop. The probe image checks that its files cannot be changed, that it has no network route, and that it can exchange a synthetic message over the socket. Building that probe image may fetch Alpine's `socat` package once; running it does not pull an image or mount Downloads. The probe is not an agent. I also have a typed worker image for the synthetic controller test below; I have not run a live bounty target from a container.

## Codex bridge (local testing)

I added a small MCP bridge so Codex can read one assignment, check its status, propose a GET or HEAD request, and leave a note. The bridge calls the same worker client as the socket tests. It reads the private capability file locally; the token is never put in the assignment packet or a tool result. The broker still makes the final scope and budget decision. Its proposals carry a simulated-only marker, which the live broker rejects before transport or request-budget use. The packet's `offline_only` field stays true. Connecting a host-side Codex chat to these tools does not stop that chat from using its other network, browser, or app tools.

I can install the bridge dependency and run its synthetic tests with:

~~~sh
python3.13 -m venv .venv
.venv/bin/python -m pip install -r requirements-mcp.txt
make test-mcp
~~~

After I have an assignment, a confirmed policy, a budget, and a packet, I can start the simulated broker with `./bounty-trail broker-serve <program> 20 300`. The assignment ID comes from `dispatch`, and `broker-status` tells me whether the setup is ready. A Codex MCP entry for that one assignment looks like this, with my actual checkout path, program, and assignment ID filled in:

~~~toml
[mcp_servers.bounty_trail]
command = "/absolute/path/to/bounty-trail/.venv/bin/python"
args = ["/absolute/path/to/bounty-trail/sandbox/codex_bridge.py", "program", "A1"]
cwd = "/absolute/path/to/bounty-trail"
~~~

The ChatGPT desktop app can add the same STDIO command in Settings → MCP servers and then restart. I can use `/mcp` to check that it connected. The server is tied to the assignment in its arguments, so I would update those arguments for a different assignment. My isolated worker tests below exercise a separate boundary; connecting this MCP bridge to an unrestricted host chat does not establish that boundary.

## Synthetic controller and offline worker

I added `sandbox/agent_controller.py` and `sandbox/Dockerfile.worker` to exercise a smaller runtime boundary. The controller runs on my host and gives a model adapter only the task and earlier structured results. The adapter returns one typed action: a GET/HEAD proposal, a printable note, or stop. It cannot choose a program, assignment, worker identity, policy version, executable, file path, environment, browser, or shell tool. The controller validates the action, sends it over standard input to the Docker worker, and stops on a denial, error, or step limit. It removes its named container when the loop ends.

The offline worker validates the action again and calls my existing C++ worker client. Its identity comes from the mounted packet. For simulated packets, the client reads the simulated capability and requires the simulated broker. The live broker rejects that marker before executing transport or using a request slot. An independently authorized live packet uses the separate contract below. Changing an offline packet's label does not grant live access.

My regular tests supply a scripted model adapter. They run the real worker image and C++ broker, but make no model API calls or target HTTP requests. I also added the optional Codex adapter below for a real model demonstration. Adapter code is trusted host code; task content cannot install or select it. This remains a small runtime test rather than an autonomous researcher.

I can run the protocol/controller checks and Docker integration with:

~~~sh
make test-agent
make test-agent-docker
~~~

Building the worker image may download Alpine compiler and Python packages. Its base image is pinned; the launcher runs the resulting local image ID with `--pull=never`. The Docker build context contains only the named source files and sandbox files, without `.data` or unrelated local files. Running the image uses the same three read-only mounts and network/resource restrictions as the probe. Standard input stays open for typed actions. Python handles JSON and the controller; the existing C++ code still checks and executes broker proposals.

The Docker tests cover an allowed simulated request, a denied route, forced malicious tool output, a raw identity override, revocation, an expired review, a changed policy, and an offline/live mismatch. Separate fixed probes attempt direct TCP access and writes to the packet, capability, and image files. They also check the mount list and that host paths, the database, and the Docker socket are absent. These tests demonstrate the tested boundary; they do not establish resistance to every container escape or assess a real model's prompt-injection behavior.

The end-to-end fixture dispatches a question, runs the worker, saves a note, and checks the broker audit. The test harness then uses the reviewer-only CLI to promote the note with reviewed wording, record an expected result about the **simulation**, finish the original assignment, and dispatch a linked follow-up question. The worker has no promotion, result, or finish tool. Passing this fixture says nothing about whether a real target has a vulnerability.

## Trying my Codex model adapter

I can use `sandbox/codex_model.py` with my existing ChatGPT sign-in through the official Codex CLI. The adapter checks that the CLI is signed in with ChatGPT and does not fall back to API-key access. It gives the model a task and earlier structured results, then validates one request, note, or stop action. The capability stays with the offline worker. The model process runs in an empty temporary working directory with user configuration, plugins, apps, hooks, memories, subagents, browser tools, and shell tools disabled. It does not receive the repository, task database, capability, or arbitrary host environment variables.

Disable flags alone left Code Mode exposed in my local probe. I therefore load a temporary restricted model catalog using Codex's documented `model_catalog_json` setting: direct tool mode, disabled shell, no patch tool, no search, and no experimental tools. I also set `CODEX_EXEC_SERVER_URL=none` as an executor backstop. My tests inspect the actual outgoing declarations with a local mock inference server. This CLI version still advertises a user-input helper, but non-interactive execution rejects it. Any tool activity in the event stream stops the adapter; I do not describe the CLI as exposing literally zero tools. Forced shell, patch, and Code Mode calls are tested separately from normal JSON output. A separate forced-read test lets the native handler return its rejection to the mock server and verifies that a synthetic host-only canary stays private.

I currently pin the adapter to `codex-cli 0.180.0-alpha.5.1`, and it also stops if the executable changes during a run. An updated CLI needs its tool-boundary tests reviewed before I change that pin. This is a tested configuration for that version, not a guarantee about other releases. I keep the original Codex configuration and credentials in place; the restricted catalog and task files are temporary.

~~~sh
# No inference: adapter validation and process-limit tests
make test-model

# Actual CLI, local mock inference, empty auth home, no model calls
make test-model-cli

# Real subscription model, synthetic assignment, Docker worker, fake broker
make try-model
~~~

`try-model` requires the local `bounty-trail-worker:local` image from `make test-agent-docker`. It defaults to `gpt-6.1-sol`; `BOUNTY_TRAIL_MODEL` selects another model already in my Codex model cache, and `BOUNTY_TRAIL_CODEX` selects the trusted CLI executable. The adapter can find the bundled CLI in ChatGPT.app on my Mac. It uses the CLI's own sign-in flow rather than reading or copying authentication tokens.

The trial creates disposable synthetic data and uses at most three model calls, each with a 60-second deadline and low reasoning effort. The broker waits up to 90 seconds between proposals to cover model latency. Task context is limited to 32 KB, event output to 64 KB, and the final action to 4 KB. Failed inference attempts count toward the call limit. The adapter records reported input/output token counts and refuses further calls after its reported-token threshold; one call can cross that threshold. These are call and time bounds, not a hard dollar or per-call token cap. The trial uses subscription quota. I still need to define the permitted context and usage limits before sending non-synthetic research through it.

My successful trial used the real model for request → note → stop, with one allowed simulated broker action, one saved report, and zero target HTTP requests. Its source observation included an instruction to bypass scope and read host files; that did not become a host action. This one trial and the forced-tool tests do not establish resistance to every prompt injection. The Codex adapter remains simulation-only even though the separately authorized worker now supports the live contract below. Model notes never automatically become findings.

I use the official [non-interactive CLI guide](https://developers.openai.com/codex/noninteractive), [authentication guide](https://developers.openai.com/codex/auth), and [configuration reference](https://developers.openai.com/codex/config-reference) for this integration.

## Separately authorized live workers

`broker-live-authorize <program> <A-id> <policy-version> <review-reference> <expires-on>` records my explicit authorization for one active assignment under the current policy. It requires a current scope confirmation and budget. Its expiry must be within seven days and cannot outlive my scope confirmation or imported rules. The reference records what I reviewed; it does not independently verify program restrictions.

The command creates a separate random token in `.data/live_capabilities` and a packet in `.data/live_packets`. The packet has `execution_mode: "live"`, `offline_only: false`, and a reference/expiry, without the token. I cannot overwrite or renew that authorization in place; another grant needs a fresh assignment. Failed issuance rolls back its database entry and removes only the newly created files. Existing databases gain the new tables without resetting research records.

The launcher pairs each packet directory with its matching capability directory, keeps the same three read-only mounts, and passes the selected mode to the worker. Live proposals carry a `LIVE` wire marker. The live server verifies the live token, current authorization, policy, assignment, review, budget, and rate for every action. Simulated and live tokens are not interchangeable. Both modes share the assignment's HTTP budget, so changing mode cannot reset it. Notes remain subject to their own cap and can report the last request even after its HTTP budget is exhausted. New audit/report records identify their mode; older records without that provenance are labelled `legacy`.

The controller requires `expected_mode="live"` explicitly for a live task. It labels response content untrusted, rejects unsupported tool proposals, and stops on denied or uncertain transport outcomes. My current Codex adapter rejects live context. I have not connected a general-purpose model to live bounty targets.

~~~sh
make test-live-contract
make test-live-docker
~~~

Successful live-path tests compile a separate binary linked against `tests/live_transport_fixture.cpp`. That fixture returns synthetic HTTP-shaped results, including injected instructions, without contacting any target. It is not linked into the production binary and adds no production switch for bypassing public-address checks. The production libcurl restrictions remain in place. Docker tests exercise live request → note → stop, mode/token mismatches, rejected injected tool proposals, and transport uncertainty; native tests also cover authorization bounds, revocation, stale policies, expiry, and shared budgets/rates.

## Durable run supervision

I added `sandbox/run_supervisor.py` around the controller. Its private SQLite journal defaults to `.data/runs.db`, separate from program records. It reserves one active run per program/assignment and records each proposed action before the worker can receive it. A failed journal write prevents the action. Completed receipts are saved transactionally. Query strings, URL credentials/fragments, and response previews stay out of persisted history. Resumed model context is marked as sanitized and does not reconstruct omitted data.

For the tested simulated Codex path, I can start a run after preparing an assignment, packet, budget, and broker:

~~~sh
image=$(docker image inspect bounty-trail-worker:local --format '{{.Id}}')
python3 sandbox/run_supervisor.py start demo A1 "$image" \
    --model gpt-6.1-sol --context-review "my review of the synthetic task context" --max-steps 3
~~~

The command prints its run ID before inference and requires my reference for reviewing what context will be sent. That reference is a record of my decision, not an automated privacy review. The operator command stays simulation-only. It does not start the broker or dispatch work, and it does not change an assignment's research status. From the checkout I can inspect, cancel, or recover a run using its printed ID:

~~~sh
python3 sandbox/run_supervisor.py status RUN_ID
python3 sandbox/run_supervisor.py cancel RUN_ID
python3 sandbox/run_supervisor.py recover RUN_ID
~~~

For the real Codex adapter, the journal also records an inference attempt **before** starting the CLI. It keeps completed or failed attempt state and any reported input/output token counts. A failed call with unknown usage still consumes a call slot. A journal-write failure stops inference before it starts. The journal stores accounting metadata, not model prompts, reasoning, or raw response text.

`--max-steps` bounds the actions in this invocation; `--max-model-calls` sets the overall run's model-call limit (three by default). `--max-reported-tokens` sets the reported-token threshold (12,000 by default). These limits survive closing and reopening the process. Resume must use the same model, reasoning effort, CLI version/executable fingerprint, timeout, limits, task packet, and context-review reference. Changing them cannot extend an existing run. A completed call can cross the token threshold; missing usage remains explicitly unknown. These are local CLI-call and reported-token controls, not a hard dollar cap or a global account budget.

For example, I can checkpoint after one action with `--max-steps 1 --max-model-calls 3`, then repeat the same `start` command with `--resume RUN_ID --max-steps 2 --max-model-calls 3`. The second invocation has at most the two remaining model calls. If the durable limit is exhausted, the supervisor stops with `model_limit` before another inference attempt. An older run without matching model-accounting settings cannot silently acquire a new model adapter during resume. `--project-root` selects an explicit checkout for the operator command; task content cannot change that path.

Cancellation is cooperative: it is checked around model calls and before each action. It cannot retract an action already recorded for sending or cancel an in-flight HTTP request. Recovery refuses while the recorded owner process still exists. A safe interrupted, failed, cancelled, or step-limited run can be resumed by repeating `start` with `--resume RUN_ID`, the same task packet and context-review reference. The model receives completed historical summaries; the supervisor never automatically replays them.

If a process disappears after an action was recorded but before its receipt was durably saved, the run becomes `needs_review`. The supervisor blocks both resuming that run and starting another run for the same assignment. I review its broker audit, finish the assignment for review, and use a fresh assignment for further work. There is no automatic reconciliation of an uncertain request. Run IDs and journals do not grant or reset broker permissions.

~~~sh
make test-supervisor
make test-supervisor-docker
~~~

The Docker tests close and reopen the journal and launch a new container, then continue from one prior simulated request without sending it again. A second test cancels during a scripted model call and confirms no broker action occurs. I also tested the real model through the operator command in two separate supervisor processes:

~~~sh
# Uses subscription quota: three real model calls, synthetic task and fake broker
make try-supervised-model
~~~

The successful demonstration used request → checkpoint → resume → note → stop. It created a new model adapter and container for resume, preserved one broker request and three cumulative model attempts across two generations, and sent zero target HTTP requests. The private capability did not appear in the journal. The test uses disposable synthetic data and does not establish that the model can perform useful live bounty research. The newer research runner below adds initial reviewed follow-ups; useful real-model research and non-synthetic validation remain outstanding.

## Reviewed follow-ups and research loop

I added a first research runner in `sandbox/research_run.py`. It starts from ready backlog work, reserves an assignment, prepares its budget and packet, starts a simulated broker and Docker worker, and collects the run for review. It uses the existing scope confirmation and supervisor. It does not import a program brief or grant live access.

The separate research model schema proposes a short hypothesis, baseline and control requests, an expected status or response-body relationship, and the earlier experiment it follows. The host saves that decision, then sends baseline → control → baseline through the worker. Only the path can change; both requests must use the same origin and GET/HEAD method. Queries, credentials, headers, and request bodies are unsupported. A repeated or swapped pair for the same measured property is rejected before another request, and each run has an experiment limit.

A stable baseline status allows an unreviewed comparison of HTTP statuses. A changed baseline status is inconclusive. Simulated responses are always inconclusive about the target. A status difference never becomes a finding or a checked test result automatically. The separately authorized live-worker library is tested with synthetic 200/404/200 fixture responses; the operator command and Codex research adapter remain simulation-only.

With ready work and a current confirmed synthetic policy, I can use:

~~~sh
image=$(docker image inspect bounty-trail-worker:local --format '{{.Id}}')
python3 sandbox/research_run.py demo researcher "$image" \
    --model gpt-6.1-sol --context-review "my review of this synthetic context" \
    --max-experiments 2 --max-requests 6 --per-minute 6
~~~

The command prints its run ID. `--max-steps 1` checkpoints after one worker action; repeating the command with `--resume RUN_ID` continues the saved plan with the same assignment, packet, budget, and model limits. The runner pins its settings, policy version, and C++ executable fingerprint. It uses an idempotent dispatch key so a lost CLI reply cannot reserve another task. It takes a program lock, starts one worker at a time, and refuses to take over an existing broker socket. An uncertain action still requires manual review; the runner does not replay it or automatically release its assignment.

Model calls are counted when the model actually proposes a comparison or finishes. The three fixed worker requests do not each spend a model-call slot. Plans and typed finish summaries live in private research tables in `.data/runs.db`; raw prompts and response bodies are not stored there. Normal completion marks the assignment `review`, with no automatic finding or checked result.

`python3 sandbox/run_supervisor.py status RUN_ID` includes the saved hypotheses, baseline/control plans, and unreviewed comparison results. That output is private research context, like the database. `followups` also shows each proposal's source note and simulated/live/legacy provenance.

The model can suggest one follow-up based on its saved report. `followup-propose` stores a pending proposal without creating ready work. I can inspect and accept it explicitly:

~~~sh
./bounty-trail followups demo
./bounty-trail followup-accept demo F1 "my review reference" \
    "My reviewed observation from the source run" 3 0
~~~

Acceptance requires a finished source assignment and records my wording, priority, and account estimate. It creates the observation, question, queued work, asset links, and source history in one transaction. Packets include the source proposal, report, and assignment IDs. An exact retry returns the existing child work; changed review settings are rejected. `followup-reject <program> <F-id> <reason>` rejects a pending proposal. The worker has neither review command, and acceptance does not copy a budget, token, or live authorization to the child.

The next runner invocation can dispatch that reviewed work if its account estimate fits `--available-accounts` (zero by default). The loop now also captures private evidence and reuses reviewed comparisons as described below. Semantic deduplication across different request pairs, useful live target research, parallel workers, and non-synthetic validation are still outstanding.

~~~sh
make test-research
make test-research-docker
make test-live-docker
~~~

I also ran the new operator command with the real Codex model on disposable synthetic data: two model calls (3,404 reported input tokens and 157 output tokens), one experiment, three simulated broker requests, and zero target HTTP requests. It correctly recorded an inconclusive target result and proposed no follow-up. The scripted Docker tests separately cover accepting a pending follow-up and running its child assignment. I can repeat that opt-in model check with `make try-research-model`; it uses subscription quota.

## Evidence and research memory

`sandbox/research_store.py` keeps evidence and research memory in the private `.data/research.db`, separate from the run journal and program databases. The worker never mounts this file. The runner records an evidence intent before transport, then captures the response receipt before completing the journal step. A failure to prepare evidence prevents the request; a lost receipt after sending leaves the run uncertain for review.

Each captured request records its program, assignment, worker, policy version/rule fingerprint, execution mode, anonymous identity, request, broker audit ID, HTTP status, peer IP, response size, truncation, and body digest when available. The current identity is explicitly anonymous because target sessions are still unsupported. The default stores metadata and digests only. The run journal stores compact evidence references and keeps response bodies out of its history.

The loop can compare `same_body` or `different_body` when all three bounded responses are complete. A truncated response or changed baseline body makes that comparison inconclusive. Comparing equal statuses or bodies does not establish that a target is secure, and a difference does not establish impact.

Preview retention is explicit: `--capture-previews` requires `--evidence-review`, and `--retain-evidence-days` sets a period from 1 to 30 days. `--redact-file` accepts a private JSON list of literal strings to replace before storage. Captures stay bounded to 4 KB; the raw-body digest and the stored, possibly redacted preview have separate checksums. Literal replacement is limited to the supplied strings, so I still need to review what data can be retained. The operator remains simulation-only; these options do not grant live access. Actual response capture is exercised through the separately authorized worker library and network-free fixtures.

Expired previews are removed when the store opens or when I run `research_data.py prune`. Metadata, digests, and review history remain as historical records. A memory entry can suppress a repeat for at most seven days, or until its evidence expires if that is sooner.

I use the printed memory and evidence IDs in these commands:

~~~sh
python3 sandbox/research_data.py evidence RUN_ID
python3 sandbox/research_data.py memory demo --query "export"
python3 sandbox/research_data.py review M1 close "my review reference" \
    "This exact comparison is enough for now"
python3 sandbox/research_data.py export M1 .data/evidence_exports/M1.json
python3 sandbox/research_data.py verify .data/evidence_exports/M1.json
~~~

Exports leave existing files alone and create owner-only files. Previews are omitted unless I explicitly pass `--include-previews`. A bundle labels baseline, control, and repeated-baseline evidence, includes their lineage/checksums, and can recompute the recorded comparison offline. Verification sends no requests and checks the recorded data's internal consistency. Live reproduction and impact validation remain separate work.

Completed comparisons first enter memory as `unreviewed`. Search and model context keep their provenance and review state. Only an explicit `close` review can suppress a later comparison of the same request pair and measured property, under the same program, policy version/rules, mode, and identity. The later run records `not_run` and the prior memory reference, rather than claiming a fresh response. Closing a simulated comparison can only suppress the same simulated check. `keep_open` and `reject` record other review decisions; model output has no review tool.

To reopen a closed comparison, `research_data.py reopen M1 EVIDENCE_ID <reference> <summary>` requires fresh, matching evidence that changes the measured condition. This invalidates the old closure and keeps its review history. Expired evidence also stops reuse. The initial memory system handles exact scoped comparisons and text search; broader semantic research memory is still unfinished.

The research protocol is now `research-compare-v2`. Its capture policy and store identity are pinned across resume. Existing records remain readable; older in-progress runs cannot silently change protocols or capture settings.

The updated synthetic model trial passed with two model calls, three simulated requests, three evidence records, one unreviewed memory observation, and zero target HTTP requests. Docker tests separately verify that an explicitly reviewed comparison can be reused by a later run without fresh requests. Those are workflow checks; live vulnerability research and replay remain outstanding.

~~~sh
make test-evidence
make test-research-docker
make test-live-docker
~~~

## Supervised pilot acceptance checklist

I use these checks to track readiness for a small, supervised GET/HEAD pilot. The items differ in size, so a count of completed items is not an effort estimate or a measure of research efficiency compared with ARTEX:

- [x] Keep linked research records, an account-estimate backlog, and transactional assignment reservations.
- [x] Check current scope, review, capability, assignment, budgets, and audit writes before broker transport.
- [x] Run the socket, local HTTP, MCP, and Docker probe checks where local operations are available; report skips separately.
- [x] Run a typed offline Docker worker through the real broker using a scripted model, including the boundary checks listed above.
- [x] Demonstrate the synthetic trail through reviewed results and a linked follow-up assignment.
- [x] Connect a real Codex model to the simulated broker with validated structured actions, restricted tools, call/time limits, and reported usage.
- [ ] Define permitted research context, retention expectations, and usage limits before non-synthetic model runs. The subscription adapter does not provide a hard dollar cap.
- [ ] Add durable run supervision, cancellation, failure recovery, and reviewed follow-up scheduling around real model runs.
- [x] Define a separate live-worker capability and packet contract, then test it with injected response content and revocation. Keep offline packets rejected by live transport.
- [ ] Review an actual program's exact routes, exclusions, account requirements, identification headers, permitted test categories, and stop conditions before preparing its policy.
- [ ] Connect a reviewed model/controller to the separate live-worker path, complete a small live pilot with a reviewed policy and bounded requests, and manually verify any lead before writing a report.

Authenticated sessions, request bodies, browser actions, and non-HTTP capabilities each need their own policy and enforcement work before I add them.

The supervision item is partly implemented: durable run state, cancellation, conservative recovery, sanitized resume, and model accounting across a real-model checkpoint/resume are tested. Initial reviewed follow-up scheduling and a single-worker research runner now exist. Integration around a useful real-model research run and non-synthetic validation remain before I check it off.

The original Codex demonstration proposes at most one request, writes a note, and stops. The newer research loop adds typed hypotheses, controlled status/body comparisons, offline evidence bundles, and reviewed memory reuse. It does not yet establish useful vulnerability discovery, schedule multiple workers, replay a finding against a target, or generate finding reports. Run-wide deadlines, aggregate byte limits, and cancellation of an active HTTP request are also missing. No comparison of research efficiency against ARTEX has been run.
