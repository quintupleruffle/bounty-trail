"""A bounded host loop. A model adapter is trusted code, its output is data.

My tests supply a scripted adapter. A remote-model adapter is not installed here.
The adapter receives context only, never the worker capability or host tools.
"""

from copy import deepcopy
import json
import os
from pathlib import Path
import selectors
import subprocess
import time
import uuid

from agent_protocol import ProtocolError, decode, validate_action


class DockerWorker:
    def __init__(self, root: Path, image: str, packet: Path):
        self.name = "bounty-trail-agent-" + uuid.uuid4().hex
        self.pending = b""
        self.closed = False
        self.process = subprocess.Popen(
            ["sh", str(root / "sandbox" / "run-worker.sh"), image, str(packet)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env={**os.environ, "BOUNTY_TRAIL_CONTAINER_NAME": self.name})

    def read(self, limit=8192, timeout=25):
        deadline = time.monotonic() + timeout
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdout, selectors.EVENT_READ)
            while b"\n" not in self.pending:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise ProtocolError("Offline worker timed out")
                chunk = os.read(self.process.stdout.fileno(), min(4096, limit + 1))
                if not chunk:
                    raise ProtocolError("Offline worker closed early")
                self.pending += chunk
                if len(self.pending) > limit:
                    raise ProtocolError("Offline worker message is too large")
        line, self.pending = self.pending.split(b"\n", 1)
        response = decode(line)
        if not isinstance(response, dict) or "error" in response:
            raise ProtocolError("Offline worker failed")
        return response

    def action(self, value):
        validate_action(value)
        line = json.dumps(value, separators=(",", ":")).encode() + b"\n"
        if len(line) > 4096:
            raise ProtocolError("Action is too large")
        try:
            self.process.stdin.write(line)
            self.process.stdin.flush()
        except (OSError, ValueError) as error:
            raise ProtocolError("Offline worker closed early") from error
        return self.read()

    def close(self):
        if self.closed:
            return
        self.closed = True
        # A killed Docker CLI can leave its container alive. Remove the named
        # container explicitly, including on malformed output and timeouts.
        try:
            subprocess.run(["docker", "rm", "-f", self.name],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=10, check=False)
        finally:
            if self.process.poll() is None:
                self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
            self.process.stdin.close()
            self.process.stdout.close()


def run_agent(worker, model, max_steps=10):
    """Call a trusted, timeout-bounded adapter for one typed action per step.

    An API adapter must supply its own model timeout and cost limit. This loop
    does not run an arbitrary CLI or load code selected by a task packet.
    """
    try:
        if type(max_steps) is not int or not 1 <= max_steps <= 99:
            raise ProtocolError("Model step limit must be between 1 and 99")
        task = worker.read(limit=66560)
        if task.get("execution_mode") != "simulated" or \
                not isinstance(task.get("packet"), dict) or \
                task["packet"].get("offline_only") is not True:
            raise ProtocolError("Expected a simulated offline task")
        context = {"task": task, "steps": []}
        for _ in range(max_steps):
            action = validate_action(model(deepcopy(context)))
            response = worker.action(action)
            context["steps"].append({"action": action, "result": response})
            if action["action"] == "stop":
                if response.get("stopped") is not True:
                    raise ProtocolError("Worker did not acknowledge stop")
                return {"state": "stopped", **context}
            broker = response.get("broker")
            if not isinstance(broker, dict) or broker.get("network_request_sent") is not False:
                raise ProtocolError("Expected a simulated broker decision")
            accepted = broker.get("allowed") if action["action"] == "request" \
                else broker.get("saved")
            if accepted is not True:
                return {"state": "blocked", **context}
        return {"state": "step_limit", **context}
    finally:
        worker.close()
