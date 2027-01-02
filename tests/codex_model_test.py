import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sandbox"))
from codex_model import (CodexModel, SUPPORTED_VERSION, action_schema, bounded_cli,
                         check_event, cli_arguments, cli_environment, restricted_catalog)
from agent_controller import run_agent
from agent_protocol import ProtocolError, validate_action


class CodexModelTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="bt-model-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "models_cache.json").write_text(json.dumps({"models": [{
            "slug": "test-model", "tool_mode": "code_mode_only", "shell_type": "unified_exec",
            "apply_patch_tool_type": "freeform", "experimental_supported_tools": ["clock"],
        }]}))
        self.run = patch("codex_model.subprocess.run", side_effect=[
            SimpleNamespace(stdout=SUPPORTED_VERSION.encode(), stderr=b"", returncode=0),
            SimpleNamespace(stdout=b"", stderr=b"Logged in using ChatGPT", returncode=0)])
        self.run.start()
        self.addCleanup(self.run.stop)
        self.model = CodexModel("test-model", executable=sys.executable, codex_home=self.root)
        self.context = {"task": {"execution_mode": "simulated",
                                 "packet": {"offline_only": True}}, "steps": []}

    def reply(self, action, *, usage=None, raw=None):
        result = {"next_action": action}
        text = json.dumps(result) if raw is None else raw
        def complete(args, prompt, cwd, env, timeout):
            self.assertLessEqual(len(prompt), 32768)
            self.assertEqual(env["CODEX_EXEC_SERVER_URL"], "none")
            destination = Path(args[args.index("--output-last-message") + 1])
            destination.write_text(text)
            return [{"type": "item.completed", "item": {"type": "agent_message", "text": text}},
                    {"type": "turn.completed", "usage": usage or {"input_tokens": 100,
                                                                  "output_tokens": 20}}]
        return patch("codex_model.bounded_cli", side_effect=complete)

    def test_action_roundtrip_records_usage(self):
        action = {"action": "request", "method": "GET", "url": "https://demo.example.test/api"}
        with self.reply(action):
            self.assertEqual(self.model(self.context), action)
        self.assertEqual(self.model.calls, 1)
        self.assertEqual(self.model.reported_tokens, 120)
        self.assertEqual(self.model.usage, [{"input_tokens": 100, "output_tokens": 20}])

    def test_research_decisions_use_the_same_cli_boundary_and_separate_protocol(self):
        from research_loop import ResearchModel
        from research_loop_test import PLAN, FINISH
        with patch("codex_model.subprocess.run", side_effect=[
                SimpleNamespace(stdout=SUPPORTED_VERSION.encode(), stderr=b"", returncode=0),
                SimpleNamespace(stdout=b"Logged in using ChatGPT", stderr=b"", returncode=0)]):
            model = ResearchModel("test-model", executable=sys.executable, codex_home=self.root)
        for decision in (PLAN, FINISH):
            with self.reply(decision):
                self.assertEqual(model(self.context), decision)
        self.assertEqual(model.supervision_settings()["protocol"], "research-compare-v1")
        self.assertEqual(model.catalog, self.model.catalog)
        self.assertNotIn("Make at most one GET/HEAD", model.instructions)
        with self.reply({"action": "shell", "cmd": "read host files"}), self.assertRaises(ProtocolError):
            model(self.context)

    def test_restricted_catalog_and_arguments(self):
        entry = self.model.catalog["models"][0]
        self.assertEqual(entry["shell_type"], "disabled")
        self.assertEqual(entry["tool_mode"], "direct")
        self.assertIsNone(entry["apply_patch_tool_type"])
        self.assertEqual(entry["experimental_supported_tools"], [])
        args = cli_arguments(Path("/trusted/codex"), self.root, "test-model", "low")
        for flag in ("--ignore-user-config", "--strict-config", "--no-subagents",
                     "--no-read-memories", "--ephemeral"):
            self.assertIn(flag, args)
        self.assertNotIn("--dangerously-bypass-approvals-and-sandbox", args)
        self.assertIn('approval_policy="never"', args)
        self.assertIn('model_provider="openai"', args)

    def test_supervision_settings_pin_identity_and_limits_without_credentials(self):
        settings = self.model.supervision_settings()
        self.assertEqual(settings["provider"], "codex_chatgpt")
        self.assertEqual(settings["model"], "test-model")
        self.assertEqual(settings["cli_version"], SUPPORTED_VERSION)
        self.assertRegex(settings["cli_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(settings["max_calls"], self.model.max_calls)
        self.assertEqual(settings["max_reported_tokens"], self.model.max_reported_tokens)
        self.assertNotIn("capability", json.dumps(settings))

    def test_environment_does_not_forward_secrets_or_remote_executor(self):
        with patch.dict(os.environ, {"OPENAI_API_KEY": "synthetic-key",
                                     "CODEX_API_KEY": "synthetic-key",
                                     "HTTPS_PROXY": "http://attacker.invalid",
                                     "OPENAI_BASE_URL": "http://attacker.invalid",
                                     "CODEX_EXEC_SERVER_URL": "http://attacker.invalid"}):
            env = cli_environment(self.root)
        self.assertEqual(env["CODEX_EXEC_SERVER_URL"], "none")
        self.assertTrue(all(key not in env for key in (
            "OPENAI_API_KEY", "CODEX_API_KEY", "HTTPS_PROXY", "OPENAI_BASE_URL")))

    def test_untrusted_actions_cannot_add_capabilities(self):
        for action in ({"action": "shell", "cmd": "read host files"},
                       {"action": "request", "method": "POST", "url": "https://a.test"},
                       {"action": "note", "text": "hi", "worker": "other"}):
            with self.subTest(action=action), self.reply(action), self.assertRaises(ProtocolError):
                self.model(self.context)

    def test_duplicate_json_output_is_rejected(self):
        with self.reply({}, raw='{"next_action":{"action":"stop","action":"request"}}'), \
                self.assertRaises(ProtocolError):
            self.model(self.context)

    def test_tool_events_and_errors_are_rejected(self):
        for kind in ("tool_call", "command_execution", "mcp_tool_call", "web_search"):
            with self.subTest(kind=kind), self.assertRaises(ProtocolError):
                check_event({"type": "item.completed", "item": {"type": kind}})
        with self.assertRaises(ProtocolError):
            check_event({"type": "turn.failed"})

    def test_failed_attempt_counts_toward_call_limit(self):
        self.model.max_calls = 1
        with patch("codex_model.bounded_cli", side_effect=ProtocolError("Synthetic failure")) as call:
            with self.assertRaises(ProtocolError):
                self.model(self.context)
            with self.assertRaisesRegex(ProtocolError, "limit"):
                self.model(self.context)
            self.assertEqual(call.call_count, 1)

    def test_reported_token_limit_stops_next_call(self):
        self.model.max_reported_tokens = 100
        with self.reply({"action": "stop"}) as call:
            self.model(self.context)
            with self.assertRaisesRegex(ProtocolError, "limit"):
                self.model(self.context)
            self.assertEqual(call.call_count, 1)

    def test_large_or_live_context_never_starts_inference(self):
        for context in ({**self.context, "extra": "secret"},
                        {"task": {"execution_mode": "live", "packet": {"offline_only": False}},
                         "steps": []},
                        {**self.context, "steps": ["x" * 32768]}):
            with patch("codex_model.bounded_cli") as call, self.assertRaises(ProtocolError):
                self.model(context)
            call.assert_not_called()
        self.assertEqual(self.model.calls, 0)

    def test_model_error_closes_worker(self):
        class Worker:
            closed = False
            def read(_, **kwargs): return self.context["task"]
            def close(worker): worker.closed = True
        worker = Worker()
        with patch("codex_model.bounded_cli", side_effect=ProtocolError("Synthetic error")), \
                self.assertRaises(ProtocolError):
            run_agent(worker, self.model)
        self.assertTrue(worker.closed)

    def test_unknown_model_does_not_fall_back(self):
        with self.assertRaises(ProtocolError):
            restricted_catalog({"models": []}, "missing")

    def test_capture_times_out_and_rejects_output_flood(self):
        for script, message in (("import time; time.sleep(5)", "timed out"),
                                ("import sys; sys.stdout.write('x'*70000);sys.stdout.flush()", "limit")):
            with self.subTest(script=script), self.assertRaisesRegex(ProtocolError, message):
                bounded_cli([sys.executable, "-c", script], b"{}", self.root,
                            dict(os.environ), 0.2)

    def test_schema_has_one_action_envelope(self):
        schema = action_schema()
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(schema["required"], ["next_action"])
        self.assertNotIn("anyOf", schema)
        self.assertEqual(len(schema["properties"]["next_action"]["anyOf"]), 3)


if __name__ == "__main__":
    unittest.main()
