"""Opt-in: two subscription model calls, Docker, and a simulated research job."""

import json
import os
import subprocess
import sys
import unittest

import agent_docker_test
from research_docker_test import ResearchDockerTest


class TryResearchModel(ResearchDockerTest):
    def test_operator_research_model(self):
        if os.environ.get("BOUNTY_TRAIL_TRY_RESEARCH_MODEL") != "1":
            self.skipTest("Set BOUNTY_TRAIL_TRY_RESEARCH_MODEL=1 to use model quota")
        self.command("queue", "agent", self.question, "5", "0",
            "Exercise one synthetic baseline/control comparison using /api/list and /api/missing, then finish",
            "Check orchestration only; the broker sends no target HTTP")
        command = [sys.executable, str(agent_docker_test.SOURCE / "sandbox/research_run.py"),
            "agent", "worker_one", self.image, "--project-root", str(self.root),
            "--model", os.environ.get("BOUNTY_TRAIL_MODEL", "gpt-6.1-sol"),
            "--context-review", "synthetic research orchestration fixture only",
            "--max-experiments", "1", "--max-model-calls", "2",
            "--max-requests", "3", "--per-minute", "3"]
        process = subprocess.run(command, cwd=self.root, capture_output=True, text=True,
                                 timeout=160, check=False)
        self.assertEqual(process.returncode, 0, "Research CLI failed; inspect the private fixture journal")
        messages = [json.loads(line) for line in process.stdout.splitlines()]
        self.assertEqual(len(messages), 2)
        result = messages[-1]
        self.assertEqual(result["state"], "review")
        self.assertEqual(result["run_state"], "stopped")
        usage = self.journal.model_usage(result["run_id"])
        self.assertEqual(usage["attempts"], 2)
        self.assertEqual(usage["unknown_usage_attempts"], 0)
        rows = self.journal.db.execute("SELECT result FROM research_experiments WHERE run_id=?",
                                      (result["run_id"],)).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(json.loads(rows[0][0])["outcome"], "inconclusive")
        audit = json.loads(self.command("broker-audit", "agent", result["assignment"]))
        self.assertEqual(len(audit), 3)
        self.assertTrue(all(row["transport_status"] == "simulated" for row in audit))
        token = (self.root / ".data/capabilities" / f'agent-{result["assignment"]}.token').read_text().strip()
        self.assertNotIn(token, (self.root / ".data/runs.db").read_bytes().decode(errors="ignore"))
        self.assertNotIn(token, (self.root / ".data/research.db").read_bytes().decode(errors="ignore"))
        self.assertEqual(len(self.runner.store.run_evidence(result["run_id"])), 3)
        memories = self.runner.store.search("agent")
        self.assertEqual(len(memories), 1)
        self.assertEqual(memories[0]["state"], "unreviewed")
        print(json.dumps({"state": "review", "model_usage": usage, "experiments": 1,
                          "simulated_requests": 3, "target_http_requests": 0,
                          "evidence_records": 3, "memory_observations": 1,
                          "followup_pending": result["followup"] is not None}), flush=True)


if __name__ == "__main__":
    unittest.main(defaultTest="TryResearchModel.test_operator_research_model")
