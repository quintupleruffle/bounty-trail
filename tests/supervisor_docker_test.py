"""Real Docker and broker; scripted inference and no target HTTP requests."""

import json
import subprocess
import sys
import unittest

import agent_docker_test
from run_supervisor import RunJournal, supervise


class SupervisorDockerTest(agent_docker_test.AgentDockerTest):
    def journal(self):
        journal = RunJournal(self.root / ".data" / "runs.db")
        self.addCleanup(journal.close)
        return journal

    def assert_container_removed(self, worker):
        self.assertTrue(worker.closed)
        result = subprocess.run(["docker", "inspect", worker.name], capture_output=True,
                                check=False, timeout=5)
        self.assertNotEqual(result.returncode, 0)

    def test_checkpoint_resume_does_not_replay_broker_action(self):
        journal = self.journal()
        worker_one = self.worker()
        assignment_id = int(self.assignment[1:])
        first = supervise(worker_one, lambda _: {
            "action": "request", "method": "GET",
            "url": "https://demo.example.test/api/list?private=resume-canary"},
            journal, "agent", assignment_id, run_id="docker_resume", max_steps=1)
        self.assertEqual(first["state"], "step_limit")
        self.assert_container_removed(worker_one)
        journal.close()

        restarted = self.journal()
        worker_two = self.worker()
        contexts = []
        def resumed_model(context):
            contexts.append(context)
            if context["steps"][-1]["action"]["action"] == "note":
                return {"action": "stop"}
            return {"action": "note", "text": "Resumed after one simulated request; no target HTTP was sent"}

        second = supervise(worker_two, resumed_model, restarted, "agent", assignment_id,
                           run_id="docker_resume", resume=True, max_steps=2)
        self.assertEqual(second["state"], "stopped")
        self.assertTrue(contexts[0]["task"]["recovered_history_sanitized"])
        self.assertEqual(len(contexts[0]["steps"]), 1)
        self.assertNotIn("?", contexts[0]["steps"][0]["action"]["url"])
        self.assertNotIn("body_base64", json.dumps(restarted.history("docker_resume")))
        self.assertEqual(self.status()["budget"]["used_requests"], 1)
        self.assertEqual(self.status()["worker_report_count"], 1)
        audit = json.loads(self.command("broker-audit", "agent", self.assignment))
        self.assertEqual(len(audit), 1)
        self.assertEqual(audit[0]["transport_status"], "simulated")
        self.assertNotIn("private=resume-canary", restarted.path.read_bytes().decode(errors="ignore"))
        self.assertEqual(restarted.status("docker_resume")["generation"], 2)
        self.assert_container_removed(worker_two)

    def test_cooperative_cancellation_prevents_real_worker_action(self):
        journal = self.journal()
        controller = self.journal()
        worker = self.worker()
        def cancelling_model(_):
            controller.cancel("docker_cancel")
            return {"action": "request", "method": "GET",
                    "url": "https://demo.example.test/api/list"}
        result = supervise(worker, cancelling_model, journal, "agent", int(self.assignment[1:]),
                           run_id="docker_cancel", max_steps=2)
        self.assertEqual(result["state"], "cancelled")
        self.assertEqual(journal.history("docker_cancel"), [])
        self.assertEqual(self.status()["budget"]["used_requests"], 0)
        self.assertEqual(self.status()["worker_report_count"], 0)
        self.assertEqual(self.command("broker-audit", "agent", self.assignment), "[]")
        self.assert_container_removed(worker)


if __name__ == "__main__":
    # Run only these additions, not the eight inherited fixture tests.
    suite = unittest.TestSuite(SupervisorDockerTest(name) for name in (
        "test_checkpoint_resume_does_not_replay_broker_action",
        "test_cooperative_cancellation_prevents_real_worker_action"))
    sys.exit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
