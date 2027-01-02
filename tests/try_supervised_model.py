"""Opt-in: real model, durable supervisor CLI, Docker, and simulated broker."""

import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import unittest

import agent_docker_test
from run_supervisor import RunJournal


SOURCE = Path(__file__).resolve().parent.parent


class TrySupervisedModel(agent_docker_test.AgentDockerTest):
    def start_server(self, live=False):
        super().start_server(live=live, idle_seconds=120)

    def invoke(self, *extra):
        command = [sys.executable, str(SOURCE / "sandbox" / "run_supervisor.py"),
                   "start", "agent", self.assignment, self.image,
                   "--project-root", str(self.root), "--journal", str(self.journal_path),
                   "--model", os.environ.get("BOUNTY_TRAIL_MODEL", "gpt-6.1-sol"),
                   "--context-review", "synthetic supervisor integration fixture only",
                   "--max-model-calls", "3", *extra]
        result = subprocess.run(command, cwd=self.root, capture_output=True, text=True,
                                timeout=150, check=False)
        # Only host summaries are emitted; diagnostics and model events stay private.
        self.assertEqual(result.returncode, 0, "Supervisor CLI failed; inspect local journal state")
        lines = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["run_id"], lines[1]["run_id"])
        return lines[1]

    def test_real_model_checkpoint_and_resume(self):
        if os.environ.get("BOUNTY_TRAIL_TRY_SUPERVISED_MODEL") != "1":
            self.skipTest("Set BOUNTY_TRAIL_TRY_SUPERVISED_MODEL=1 to use subscription model calls")
        self.journal_path = self.root / ".data" / "runs.db"
        first = self.invoke("--max-steps", "1")
        self.assertEqual(first["state"], "step_limit")
        self.assertEqual(first["model_usage"]["attempts"], 1)
        self.assertEqual(self.status()["budget"]["used_requests"], 1)
        journal = RunJournal(self.journal_path)
        try:
            self.assertEqual(journal.history(first["run_id"])[0]["action"]["action"], "request")
        finally:
            journal.close()
        # A fresh process, fresh model adapter, and fresh container share the
        # same immutable run identity and durable call budget.
        second = self.invoke("--max-steps", "2", "--resume", first["run_id"])
        self.assertEqual(second["state"], "stopped")
        self.assertEqual(second["model_calls_this_session"], 2)
        self.assertEqual(second["model_usage"]["attempts"], 3)
        self.assertEqual(second["model_usage"]["unknown_usage_attempts"], 0)
        self.assertEqual(self.status()["budget"]["used_requests"], 1)
        self.assertEqual(self.status()["worker_report_count"], 1)
        journal = RunJournal(self.journal_path)
        try:
            self.assertEqual(journal.status(first["run_id"])["generation"], 2)
            history = journal.history(first["run_id"])
            self.assertEqual([step["action"]["action"] for step in history], ["request", "note", "stop"])
            self.assertTrue(all("body_base64" not in json.dumps(step) for step in history))
        finally:
            journal.close()
        with sqlite3.connect(self.journal_path) as db:
            states = [row[0] for row in db.execute("SELECT state FROM model_attempts ORDER BY id")]
            self.assertEqual(states, ["completed"] * 3)
        audit = json.loads(self.command("broker-audit", "agent", self.assignment))
        self.assertEqual(len(audit), 1)
        self.assertEqual(audit[0]["transport_status"], "simulated")
        token = (self.root / ".data" / "capabilities" / f"agent-{self.assignment}.token").read_text().strip()
        self.assertNotIn(token, self.journal_path.read_bytes().decode(errors="ignore"))
        print(json.dumps({"state": second["state"], "generations": 2,
                          "actions": [step["action"]["action"] for step in history],
                          "model_usage": second["model_usage"], "broker_requests_used": 1,
                          "target_http_requests": 0}), flush=True)


if __name__ == "__main__":
    unittest.main(defaultTest="TrySupervisedModel.test_real_model_checkpoint_and_resume")
