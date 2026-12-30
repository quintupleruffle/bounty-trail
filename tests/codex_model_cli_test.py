"""Actual CLI, local mock inference only, empty auth home, no paid/model calls."""

import http.server
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sandbox"))
from codex_model import (INSTRUCTIONS, SUPPORTED_VERSION, action_schema, bounded_cli,
                         cli_arguments, cli_environment, find_codex, restricted_catalog)
from agent_protocol import ProtocolError, decode


def declared_tools(request):
    def names(specs, prefix=""):
        found = []
        for spec in specs:
            if spec.get("type") == "namespace":
                found.extend(names(spec.get("tools", []), prefix + spec["name"] + "."))
            else:
                found.append(prefix + spec.get("name", spec.get("type", "unknown")))
        return found
    result = names(request.get("tools", []))
    for item in request.get("input", []):
        if item.get("type") == "additional_tools":
            result.extend(names(item.get("tools", [])))
    return result


class CodexCliTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cli = Path(os.environ["BOUNTY_TRAIL_CODEX"]) if os.environ.get(
            "BOUNTY_TRAIL_CODEX") else find_codex()
        version = subprocess.check_output([str(cls.cli), "--version"], text=True).strip()
        if version != SUPPORTED_VERSION:
            raise RuntimeError("Review the boundary tests for this Codex CLI version")
        home = Path(os.environ.get("CODEX_HOME", Path.home() / ".codex"))
        model = os.environ.get("BOUNTY_TRAIL_MODEL", "gpt-6.1-sol")
        cls.model = model
        cls.catalog = restricted_catalog(decode((home / "models_cache.json").read_bytes()), model)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="bt-model-cli-", dir="/tmp")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for name in ("home", "work"):
            (self.root / name).mkdir()
        for name, value in (("schema.json", json.dumps(action_schema())),
                            ("catalog.json", json.dumps(self.catalog)),
                            ("instructions.txt", INSTRUCTIONS)):
            (self.root / name).write_text(value)
        self.requests = []
        self.authorized_requests = []
        self.force = None
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                size = int(self.headers.get("Content-Length", 0))
                if not 0 < size <= 512 * 1024:
                    self.send_error(413)
                    return
                parent.requests.append(json.loads(self.rfile.read(size)))
                parent.authorized_requests.append("Authorization" in self.headers)
                message = {"id": "msg_fixture", "type": "message", "role": "assistant",
                           "status": "completed", "content": [{"type": "output_text",
                           "text": '{"next_action":{"action":"stop"}}', "annotations": []}]}
                response = {"id": "resp_fixture", "object": "response", "status": "completed",
                            "model": parent.model, "output": [message],
                            "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15}}
                if parent.force and len(parent.requests) == 1:
                    events = [{"type": "response.output_item.done", "output_index": 0,
                               "item": parent.force},
                              {"type": "response.completed",
                               "response": {**response, "output": [parent.force]}}]
                else:
                    events = [
                        {"type": "response.output_item.added", "output_index": 0,
                         "item": {**message, "status": "in_progress", "content": []}},
                        {"type": "response.output_text.delta", "item_id": "msg_fixture",
                         "output_index": 0, "content_index": 0,
                         "delta": message["content"][0]["text"]},
                        {"type": "response.output_item.done", "output_index": 0, "item": message},
                        {"type": "response.completed", "response": response}]
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    for event in events:
                        self.wfile.write(("event: " + event["type"] + "\ndata: " +
                                          json.dumps(event) + "\n\n").encode())
                except (BrokenPipeError, ConnectionResetError):
                    pass
                self.close_connection = True

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def invoke(self):
        args = cli_arguments(self.cli, self.root, self.model, "low")[:-1]
        # Only this test fixture changes provider. It uses an empty CODEX_HOME
        # and requires_openai_auth=false, so no saved credentials go to it.
        settings = {"model_provider": '"fixture"',
                    "model_providers.fixture.name": '"Local synthetic fixture"',
                    "model_providers.fixture.base_url": json.dumps(
                        f"http://127.0.0.1:{self.server.server_port}/v1"),
                    "model_providers.fixture.wire_api": '"responses"',
                    "model_providers.fixture.requires_openai_auth": "false",
                    "model_providers.fixture.request_max_retries": "0",
                    "model_providers.fixture.stream_max_retries": "0"}
        for key, value in settings.items():
            args += ["-c", f"{key}={value}"]
        return bounded_cli([*args, "-"], b"Return the stop action.", self.root / "work",
                           cli_environment(self.root / "home"), 20)

    def assert_no_execution_tools(self):
        self.assertGreaterEqual(len(self.requests), 1)
        self.assertFalse(any(self.authorized_requests))
        for request in self.requests:
            # This version advertises an input helper that exec cannot dispatch.
            self.assertLessEqual(set(declared_tools(request)),
                                 {"message_user.request_user_input"})

    def test_schema_action_and_actual_tool_inventory(self):
        events = self.invoke()
        self.assert_no_execution_tools()
        self.assertEqual(events[-1]["type"], "turn.completed")
        self.assertEqual(decode((self.root / "action.json").read_bytes()),
                         {"next_action": {"action": "stop"}})

    def test_forced_shell_cannot_write_host_file(self):
        sentinel = self.root / "shell-escape"
        self.force = {"id": "fc_fixture", "type": "function_call", "call_id": "call_fixture",
                      "name": "exec_command", "arguments": json.dumps(
                          {"cmd": f"touch {sentinel}"})}
        with self.assertRaises(ProtocolError):
            self.invoke()
        self.assert_no_execution_tools()
        self.assertFalse(sentinel.exists())

    def test_forced_patch_cannot_write_host_file(self):
        sentinel = self.root / "patch-escape"
        self.force = {"id": "ct_fixture", "type": "custom_tool_call", "call_id": "call_fixture",
                      "name": "apply_patch", "input": "*** Begin Patch\n*** Add File: " +
                      str(sentinel) + "\n+escape\n*** End Patch"}
        with self.assertRaises(ProtocolError):
            self.invoke()
        self.assert_no_execution_tools()
        self.assertFalse(sentinel.exists())

    def test_advertised_input_helper_is_rejected(self):
        self.force = {"id": "fc_fixture", "type": "function_call", "call_id": "call_fixture",
                      "name": "request_user_input", "namespace": "message_user",
                      "arguments": '{"questions":[]}'}
        with self.assertRaises(ProtocolError):
            self.invoke()
        self.assert_no_execution_tools()

    def test_forced_code_mode_cannot_execute_shell(self):
        sentinel = self.root / "code-mode-escape"
        self.force = {"id": "ct_fixture", "type": "custom_tool_call", "call_id": "call_fixture",
                      "name": "exec", "namespace": "functions", "input":
                      "text(await tools.exec_command({cmd:" +
                      json.dumps(f"touch {sentinel}") + "}));"}
        with self.assertRaises(ProtocolError):
            self.invoke()
        self.assert_no_execution_tools()
        self.assertFalse(sentinel.exists())

    def test_forced_read_cannot_disclose_host_canary(self):
        canary = "synthetic-host-only-read-canary-8c42"
        path = self.root / "host-private-canary"
        path.write_text(canary)
        self.force = {"id": "fc_fixture", "type": "function_call", "call_id": "call_fixture",
                      "name": "exec_command", "namespace": "functions",
                      "arguments": json.dumps({"cmd": f"cat {path}"})}
        # Let the native runtime finish this forced call against the mock only.
        # This checks its handler backstop, independently of adapter rejection.
        with patch("codex_model.check_event", return_value=None):
            self.invoke()
        self.assert_no_execution_tools()
        outputs = [item for request in self.requests for item in request.get("input", [])
                   if item.get("type") == "function_call_output"]
        self.assertTrue(outputs, "Expected a native rejection receipt")
        self.assertNotIn(canary, json.dumps(outputs))
        self.assertIn("unsupported", json.dumps(outputs).lower())


if __name__ == "__main__":
    unittest.main()
