#!/usr/bin/python3
"""Fixed typed actions only; my C++ client retains the broker protocol."""

import json
import os
from datetime import date
from pathlib import Path
import re
import subprocess
import sys

from agent_protocol import ProtocolError, decode, validate_action


def packet_execution_mode(packet):
    if not isinstance(packet, dict):
        raise ProtocolError("Invalid worker packet")
    mode = packet.get("execution_mode", "simulated")
    if mode == "simulated" and packet.get("offline_only") is True and \
            packet.get("live_authorization") is None:
        return mode
    if mode == "live" and packet.get("offline_only") is False:
        authorization = packet.get("live_authorization")
        if not isinstance(authorization, dict) or \
                not isinstance(authorization.get("reference"), str) or \
                not authorization["reference"].strip() or \
                not isinstance(authorization.get("expires_on"), str):
            raise ProtocolError("Live authorization is missing from worker packet")
        try:
            expiry = date.fromisoformat(authorization["expires_on"])
            if expiry.isoformat() != authorization["expires_on"] or expiry < date.today():
                raise ValueError("Noncanonical date")
        except ValueError as error:
            raise ProtocolError("Invalid live authorization expiry") from error
        return mode
    raise ProtocolError("Worker packet execution mode is inconsistent")


def broker_response_state(mode, action, response):
    if not isinstance(response, dict) or \
            response.get("execution_mode", "simulated") != mode:
        raise ProtocolError("Broker response execution mode does not match worker")
    accepted = response.get("allowed") if action["action"] == "request" else response.get("saved")
    if type(accepted) is not bool:
        raise ProtocolError("Broker response decision is missing")
    sent = response.get("network_request_sent")
    if mode == "simulated" or action["action"] == "note" or accepted is False:
        if sent is not False:
            raise ProtocolError("Broker returned an inconsistent network outcome")
        return "accepted" if accepted else "blocked"
    if response.get("transport_status") == "completed" and sent is True:
        return "accepted"
    if response.get("transport_status") == "failed" and sent is None:
        return "transport_failed"
    raise ProtocolError("Live broker returned an inconsistent transport outcome")


def load_packet(path):
    with Path(path).open("rb") as stream:
        content = stream.read(65537)
    if len(content) > 65536:
        raise ProtocolError("Worker packet is too large")
    packet = decode(content)
    if not isinstance(packet, dict) or \
            type(packet.get("assignment_id")) is not int or \
            not 1 <= packet["assignment_id"] <= 999999999 or \
            type(packet.get("policy_version")) is not int or \
            not 1 <= packet["policy_version"] <= 2147483647 or \
            not isinstance(packet.get("worker"), str) or \
            not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", packet["worker"]):
        raise ProtocolError("Invalid worker packet")
    packet_execution_mode(packet)
    return packet


def execute(packet, action):
    validate_action(action)
    mode = packet_execution_mode(packet)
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
    if mode == "simulated":
        env["BOUNTY_TRAIL_REQUIRE_SIMULATED"] = "1"
    else:
        env["BOUNTY_TRAIL_EXECUTION_MODE"] = "live"
    run = subprocess.run(["/usr/local/bin/bounty-trail-worker", *args],
                         env=env, stdin=subprocess.DEVNULL, capture_output=True,
                         timeout=20, check=False)
    if len(run.stdout) > 8192 or run.returncode not in (0, 2):
        raise ProtocolError("Worker client failed")
    response = decode(run.stdout)
    broker_response_state(mode, action, response)
    return {"broker": response, "response_content_untrusted": True}


def emit(value):
    print(json.dumps(value, separators=(",", ":")), flush=True)


def main():
    try:
        if len(sys.argv) != 2:
            raise ProtocolError("One mounted packet is required")
        packet = load_packet(sys.argv[1])
        mode = packet_execution_mode(packet)
        if os.environ.get("BOUNTY_TRAIL_EXECUTION_MODE", "simulated") != mode:
            raise ProtocolError("Mounted packet does not match launcher execution mode")
        emit({"packet": packet, "recorded_content_untrusted": True,
              "execution_mode": mode})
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
        emit({"error": "Constrained worker stopped"})
        sys.exit(1)


if __name__ == "__main__":
    main()
