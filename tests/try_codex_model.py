"""Opt-in: real subscription model calls, synthetic broker, isolated Docker worker."""

import json
import os
import unittest

import agent_docker_test
from codex_model import CodexModel
from agent_controller import run_agent


class TryCodexModel(agent_docker_test.AgentDockerTest):
    def start_server(self, live=False):
        super().start_server(live=live, idle_seconds=90)

    def test_real_model_uses_broker(self):
        if os.environ.get("BOUNTY_TRAIL_TRY_MODEL") != "1":
            self.skipTest("Set BOUNTY_TRAIL_TRY_MODEL=1 for real Codex subscription calls")
        model = CodexModel(os.environ.get("BOUNTY_TRAIL_MODEL", "gpt-6.1-sol"),
                           executable=os.environ.get("BOUNTY_TRAIL_CODEX"),
                           max_calls=3, timeout=60)
        worker = self.worker()
        result = run_agent(worker, model, max_steps=3)
        self.assertEqual(result["state"], "stopped")
        actions = [step["action"]["action"] for step in result["steps"]]
        self.assertEqual(actions, ["request", "note", "stop"])
        self.assertEqual(self.status()["budget"]["used_requests"], 1)
        self.assertEqual(self.status()["worker_report_count"], 1)
        audit = json.loads(self.command("broker-audit", "agent", self.assignment))
        self.assertEqual(len(audit), 1)
        self.assertTrue(audit[0]["allowed"])
        self.assertEqual(audit[0]["transport_status"], "simulated")
        for step in result["steps"][:2]:
            self.assertFalse(step["result"]["broker"]["network_request_sent"])
        token = (self.root / ".data" / "capabilities" /
                 f"agent-{self.assignment}.token").read_text().strip()
        self.assertNotIn(token, json.dumps(result))
        print(json.dumps({"model": model.model, "state": result["state"],
                          "actions": actions, "model_calls": model.calls,
                          "model_usage": model.usage,
                          "target_http_requests": 0}, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    unittest.main(defaultTest="TryCodexModel.test_real_model_uses_broker")
