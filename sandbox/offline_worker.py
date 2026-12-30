#!/usr/bin/python3
"""Fixed typed actions only; my C++ client retains the broker protocol."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys

from agent_protocol import ProtocolError, decode, validate_action


def load_packet(path):
    with Path(path).open("rb") as stream:
        content = stream.read(65537)
    if len(content) > 65536:
        raise ProtocolError("Worker packet is too large")
    packet = decode(content)
    if not isinstance(packet, dict) or packet.get("offline_only") is not True or \
            type(packet.get("assignment_id")) is not int or \
            not 1 <= packet["assignment_id"] <= 999999999 or \
            type(packet.get("policy_version")) is not int or \
            not 1 <= packet["policy_version"] <= 2147483647 or \
            not isinstance(packet.get("worker"), str) or \
            not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", packet["worker"]):
        raise ProtocolError("Invalid offline worker packet")
    return packet


def execute(packet, action):
    validate_action(action)
    if action["action"] == "stop":
        return {"stopped": True}
    identity = [f'A{packet["assignment_id"]}', packet["worker"],
                str(packet["policy_version"])]
    if action["action"] == "note":
        args = ["report", *identity, action["text"]]
    else:
        args = [*identity, action["method"], action["url"]]
    # No executable, path, environment, identity, or shell comes from model output.
    env = {name: os.environ[name] for name in (
        "BOUNTY_TRAIL_BROKER_SOCKET", "BOUNTY_TRAIL_CAPABILITY_FILE")}
    env["BOUNTY_TRAIL_REQUIRE_SIMULATED"] = "1"
    run = subprocess.run(["/usr/local/bin/bounty-trail-worker", *args],
                         env=env, stdin=subprocess.DEVNULL, capture_output=True,
                         timeout=20, check=False)
    if len(run.stdout) > 8192 or run.returncode not in (0, 2):
        raise ProtocolError("Worker client failed")
    response = decode(run.stdout)
    if not isinstance(response, dict) or response.get("network_request_sent") is not False:
        raise ProtocolError("Expected a simulated broker response")
    return {"broker": response, "response_content_untrusted": True}


def emit(value):
    print(json.dumps(value, separators=(",", ":")), flush=True)


def main():
    try:
        if len(sys.argv) != 2:
            raise ProtocolError("One mounted packet is required")
        packet = load_packet(sys.argv[1])
        emit({"packet": packet, "recorded_content_untrusted": True,
              "execution_mode": "simulated"})
        for _ in range(100):
            line = sys.stdin.buffer.readline(4097)
            if not line:
                return
            if len(line) > 4096 or not line.endswith(b"\n"):
                raise ProtocolError("Worker action exceeds framing limit")
            response = execute(packet, decode(line))
            emit(response)
            if response.get("stopped"):
                return
        raise ProtocolError("Worker action limit reached")
    except (ProtocolError, OSError, subprocess.TimeoutExpired):
        emit({"error": "Offline worker stopped"})
        sys.exit(1)


if __name__ == "__main__":
    main()
