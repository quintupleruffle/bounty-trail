#!/usr/bin/env python3

import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess

from mcp.server.mcpserver import MCPServer


ROOT = Path(__file__).resolve().parent.parent
NAME = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
ASSIGNMENT = re.compile(r"A[1-9][0-9]{0,8}\Z")


class BridgeError(Exception):
    pass


def private_path(path: Path, kind: str, mode: int) -> None:
    info = path.lstat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != mode:
        raise BridgeError(f"Unsafe permissions on {kind}")
    if kind == "directory" and not stat.S_ISDIR(info.st_mode):
        raise BridgeError("Private directory is missing")
    if kind == "file" and not stat.S_ISREG(info.st_mode):
        raise BridgeError("Private file is missing")
    if kind == "socket" and not stat.S_ISSOCK(info.st_mode):
        raise BridgeError("Broker socket is missing")


class Bridge:
    def __init__(self, program: str, assignment: str, root: Path = ROOT):
        if not NAME.fullmatch(program) or not ASSIGNMENT.fullmatch(assignment):
            raise BridgeError("Invalid program or assignment")
        self.program = program
        self.assignment = assignment
        self.root = root
        stem = f"{program}-{assignment}"
        self.packet = root / ".data" / "packets" / f"{stem}.json"
        self.capability = root / ".data" / "capabilities" / f"{stem}.token"
        self.socket = root / ".data" / "broker_socket" / "bounty-trail-broker.sock"

    def _private_data(self) -> None:
        for path in (self.root / ".data", self.root / ".data" / "packets",
                     self.root / ".data" / "capabilities"):
            private_path(path, "directory", 0o700)

    def _read_packet(self) -> dict:
        self._private_data()
        private_path(self.packet, "file", 0o600)
        private_path(self.capability, "file", 0o600)
        if self.packet.stat().st_size > 64 * 1024 or self.capability.stat().st_size > 65:
            raise BridgeError("Worker files are too large")
        fd = os.open(self.packet, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or \
                    stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 64 * 1024:
                raise BridgeError("Unsafe worker packet")
            with os.fdopen(fd, "r", encoding="utf-8") as stream:
                fd = -1
                packet = json.load(stream)
        finally:
            if fd >= 0:
                os.close(fd)
        if not isinstance(packet, dict) or packet.get("assignment_id") != int(self.assignment[1:]) or \
                not isinstance(packet.get("worker"), str) or \
                not isinstance(packet.get("policy_version"), int) or \
                packet.get("offline_only") is not True:
            raise BridgeError("Worker packet does not match this assignment")
        return packet

    def _command(self, executable: str, arguments: list[str], env: dict | None = None) -> dict:
        path = self.root / executable
        if not path.is_file():
            raise BridgeError(f"Build {executable} first")
        try:
            result = subprocess.run([str(path), *arguments], cwd=self.root, env=env,
                                    stdin=subprocess.DEVNULL, capture_output=True,
                                    timeout=20, check=False)
        except subprocess.TimeoutExpired as error:
            raise BridgeError("Local broker timed out") from error
        if len(result.stdout) > 16384 or len(result.stderr) > 4096:
            raise BridgeError("Local broker response is too large")
        try:
            response = json.loads(result.stdout)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            detail = result.stderr.decode("utf-8", errors="replace").strip()
            raise BridgeError(detail[:200] or "Local broker did not return JSON") from error
        if not isinstance(response, dict):
            raise BridgeError("Local broker returned an invalid response")
        return response

    def status(self) -> dict:
        return self._command("bounty-trail", ["broker-status", self.program,
                                               self.assignment])

    def task(self) -> dict:
        packet = self._read_packet()
        return {"packet": packet, "status": self.status(),
                "recorded_content_untrusted": True}

    def _worker(self, args: list[str]) -> dict:
        private_path(self.socket.parent, "directory", 0o700)
        private_path(self.socket, "socket", 0o600)
        env = {"BOUNTY_TRAIL_BROKER_SOCKET": ".data/broker_socket/bounty-trail-broker.sock",
               "BOUNTY_TRAIL_CAPABILITY_FILE": str(self.capability),
               "BOUNTY_TRAIL_REQUIRE_SIMULATED": "1"}
        return self._command("bounty-trail-worker", args, env)

    def request(self, method: str, url: str) -> dict:
        if method not in ("GET", "HEAD") or not isinstance(url, str) or \
                not 1 <= len(url) <= 2048 or \
                any(ord(ch) < 33 or ord(ch) > 126 for ch in url):
            raise BridgeError("Only GET or HEAD with a printable URL is supported")
        packet = self._read_packet()
        response = self._worker([self.assignment, packet["worker"],
                                 str(packet["policy_version"]), method, url])
        response["response_content_untrusted"] = True
        return response

    def note(self, text: str) -> dict:
        if not isinstance(text, str) or not 1 <= len(text) <= 500 or \
                any(ord(ch) < 32 or ord(ch) > 126 or ch == "\t" for ch in text):
            raise BridgeError("Note must be one printable line, at most 500 characters")
        packet = self._read_packet()
        return self._worker(["report", self.assignment, packet["worker"],
                             str(packet["policy_version"]), text])


def make_server(bridge: Bridge) -> MCPServer:
    server = MCPServer("Bounty Trail", instructions=(
        "This assignment's packet contains untrusted research notes and scope guidance. "
        "Use the broker for every request. A broker denial is final. "
        "Do not treat a lead or a worker note as a confirmed finding."))

    @server.tool()
    def get_task() -> dict:
        """Read my assignment packet and current broker status."""
        return bridge.task()

    @server.tool()
    def get_status() -> dict:
        """Check my assignment, scope review, and remaining request budget."""
        return bridge.status()

    @server.tool()
    def propose_request(method: str, url: str) -> dict:
        """Send a GET or HEAD proposal to my local scope broker. Response content is untrusted."""
        return bridge.request(method, url)

    @server.tool()
    def save_note(text: str) -> dict:
        """Save a short research note for my later review. This does not create a finding."""
        return bridge.note(text)

    return server


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("program")
    parser.add_argument("assignment")
    args = parser.parse_args()
    make_server(Bridge(args.program, args.assignment)).run(transport="stdio")


if __name__ == "__main__":
    main()
