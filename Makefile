CXX ?= c++
CXXFLAGS ?= -std=c++17 -Wall -Wextra -pedantic -O2
LDLIBS ?= -lsqlite3 -lcurl

all: bounty-trail bounty-trail-worker

bounty-trail: main.cpp scope_gate.cpp scope_gate.hpp broker.cpp broker.hpp broker_socket.cpp broker_socket.hpp http_transport.cpp http_transport.hpp
	$(CXX) $(CXXFLAGS) main.cpp scope_gate.cpp broker.cpp broker_socket.cpp http_transport.cpp -o $@ $(LDLIBS)

bounty-trail-worker: worker_client.cpp broker_socket.cpp broker_socket.hpp
	$(CXX) $(CXXFLAGS) worker_client.cpp broker_socket.cpp -o $@

test: bounty-trail bounty-trail-worker
	sh tests/smoke.sh
	sh tests/broker.sh
	sh tests/sandbox.sh
	sh tests/socket.sh
	sh tests/socket_multi.sh
	sh tests/asset_map.sh
	sh tests/broker_status.sh
	sh tests/scope_batch.sh
	sh tests/http_transport.sh
	sh tests/http_local.sh
	sh tests/broker_live.sh

test-mcp: bounty-trail bounty-trail-worker
	.venv/bin/python tests/codex_bridge_test.py

test-docker:
	docker build --pull=false -f sandbox/Dockerfile.probe -t bounty-trail-probe:local .
	python3 tests/docker_probe_test.py

test-agent:
	python3 tests/agent_test.py

test-agent-docker: bounty-trail bounty-trail-worker
	docker build --pull=false -f sandbox/Dockerfile.worker -t bounty-trail-worker:local .
	python3 tests/agent_docker_test.py

test-model:
	python3 tests/codex_model_test.py

test-model-cli:
	python3 tests/codex_model_cli_test.py

test-live-contract:
	sh tests/live_contract.sh

test-live-docker: test-agent-docker
	sh tests/live_contract.sh LiveDockerTest

test-supervisor:
	python3 tests/supervisor_test.py

test-research: bounty-trail bounty-trail-worker
	python3 tests/followup_test.py
	python3 tests/research_loop_test.py

test-evidence:
	python3 tests/research_store_test.py

test-research-docker: test-agent-docker
	python3 tests/research_docker_test.py

test-supervisor-docker: bounty-trail bounty-trail-worker
	python3 tests/supervisor_docker_test.py

try-model: bounty-trail bounty-trail-worker
	BOUNTY_TRAIL_TRY_MODEL=1 python3 tests/try_codex_model.py

try-supervised-model: bounty-trail bounty-trail-worker
	BOUNTY_TRAIL_TRY_SUPERVISED_MODEL=1 python3 tests/try_supervised_model.py

try-research-model: bounty-trail bounty-trail-worker
	BOUNTY_TRAIL_TRY_RESEARCH_MODEL=1 python3 tests/try_research_model.py

clean:
	rm -f bounty-trail bounty-trail-worker

.PHONY: all test test-mcp test-docker test-agent test-agent-docker test-model test-model-cli try-model try-supervised-model try-research-model test-live-contract test-live-docker test-supervisor test-supervisor-docker test-research test-research-docker test-evidence clean
