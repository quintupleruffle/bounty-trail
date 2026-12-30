from copy import deepcopy
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sandbox"))
from run_supervisor import RunJournal, action_summary, supervise
from agent_protocol import ProtocolError


TASK = {"execution_mode": "simulated", "packet": {"assignment_id": 1,
        "policy_version": 1, "worker": "worker_one", "offline_only": True}}
REQUEST = {"action": "request", "method": "GET", "url": "https://demo.example.test/api?secret=hidden"}


class Worker:
    def __init__(self, task=TASK, outcome=None):
        self.task = deepcopy(task)
        self.actions = []
        self.closed = False
        self.outcome = outcome

    def read(self, **kwargs):
        return deepcopy(self.task)

    def action(self, action):
        self.actions.append(action)
        if self.outcome:
            return self.outcome(action)
        if action["action"] == "stop":
            return {"stopped": True}
        return {"broker": {"allowed": True, "network_request_sent": False,
                            "execution_mode": "simulated", "body_base64": "DO NOT PERSIST"},
                "response_content_untrusted": True}

    def close(self):
        self.closed = True


class SupervisorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="bt-supervisor-")
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "private" / "runs.db"
        self.journal = RunJournal(self.path)
        self.addCleanup(self.journal.close)

    def run_loop(self, worker, model, **kwargs):
        return supervise(worker, model, self.journal, "demo", 1, run_id="run1", **kwargs)

    def test_checkpoint_resume_uses_history_without_replaying_action(self):
        first = self.run_loop(Worker(), lambda _: REQUEST, max_steps=1)
        self.assertEqual(first["state"], "step_limit")
        restarted = RunJournal(self.path)
        self.addCleanup(restarted.close)
        contexts = []
        def model(context):
            contexts.append(context)
            return {"action": "stop"}
        worker = Worker()
        second = supervise(worker, model, restarted, "demo", 1, run_id="run1", resume=True)
        self.assertEqual(second["state"], "stopped")
        self.assertEqual(worker.actions, [{"action": "stop"}])
        self.assertEqual(len(contexts[0]["steps"]), 1)
        self.assertNotIn("?", contexts[0]["steps"][0]["action"]["url"])
        self.assertTrue(contexts[0]["task"]["recovered_history_sanitized"])
        self.assertNotIn("body_base64", json.dumps(restarted.history("run1")))
        self.assertNotIn("secret=hidden", self.path.read_bytes().decode(errors="ignore"))
        self.assertNotIn("DO NOT PERSIST", self.path.read_bytes().decode(errors="ignore"))

    def test_cancellation_during_model_prevents_worker_action(self):
        other = RunJournal(self.path)
        self.addCleanup(other.close)
        def model(_):
            other.cancel("run1")
            return REQUEST
        worker = Worker()
        result = self.run_loop(worker, model)
        self.assertEqual(result["state"], "cancelled")
        self.assertEqual(worker.actions, [])
        self.assertTrue(worker.closed)

    def test_second_process_cannot_claim_active_assignment(self):
        self.journal.claim("run1", "demo", 1, TASK, False)
        other = RunJournal(self.path)
        self.addCleanup(other.close)
        with self.assertRaises(sqlite3.IntegrityError):
            other.claim("run2", "demo", 1, TASK, False)

    def test_unknown_action_outcome_blocks_resume_and_new_run(self):
        def disconnected(_):
            raise OSError("Synthetic connection loss after send")
        worker = Worker(outcome=disconnected)
        with self.assertRaises(OSError):
            self.run_loop(worker, lambda _: REQUEST)
        self.assertEqual(self.journal.status("run1")["state"], "needs_review")
        self.assertTrue(self.journal.status("run1")["pending"])
        with self.assertRaises(ProtocolError):
            self.run_loop(Worker(), lambda _: REQUEST, resume=True)
        with self.assertRaises(sqlite3.IntegrityError):
            self.journal.claim("run2", "demo", 1, TASK, False)

    def test_malformed_response_keeps_uncertainty(self):
        worker = Worker(outcome=lambda _: {"broker": {"network_request_sent": False}})
        with self.assertRaises(ProtocolError):
            self.run_loop(worker, lambda _: REQUEST)
        self.assertEqual(self.journal.status("run1")["state"], "needs_review")

    def test_journal_write_failure_prevents_action(self):
        worker = Worker()
        with patch.object(self.journal, "before_action", side_effect=sqlite3.OperationalError("disk full")):
            with self.assertRaises(sqlite3.OperationalError):
                self.run_loop(worker, lambda _: REQUEST)
        self.assertEqual(worker.actions, [])
        self.assertTrue(worker.closed)

    def test_changed_packet_cannot_resume(self):
        self.run_loop(Worker(), lambda _: REQUEST, max_steps=1)
        worker = Worker()
        worker.task["packet"]["policy_version"] = 2
        with self.assertRaisesRegex(ProtocolError, "packet changed"):
            self.run_loop(worker, lambda _: {"action": "stop"}, resume=True)
        self.assertTrue(worker.closed)

    def test_model_failure_is_recoverable_before_an_action(self):
        def failed(_):
            raise TimeoutError("Synthetic inference failure")
        with self.assertRaises(TimeoutError):
            self.run_loop(Worker(), failed)
        self.assertEqual(self.journal.status("run1")["state"], "failed")
        result = self.run_loop(Worker(), lambda _: {"action": "stop"}, resume=True)
        self.assertEqual(result["state"], "stopped")

    def test_live_transport_uncertainty_is_never_automatically_replayed(self):
        task = deepcopy(TASK)
        task.update(execution_mode="live")
        task["packet"].update(offline_only=False, execution_mode="live",
                              live_authorization={"reference": "synthetic", "expires_on": "2099-01-01"})
        worker = Worker(task, lambda _: {"broker": {"allowed": True, "execution_mode": "live",
                                                  "transport_status": "failed", "network_request_sent": None}})
        with self.assertRaisesRegex(ProtocolError, "uncertain"):
            self.run_loop(worker, lambda _: REQUEST, expected_mode="live")
        self.assertEqual(self.journal.status("run1")["state"], "needs_review")

    def test_abandoned_owner_requires_explicit_recovery(self):
        self.journal.claim("run1", "demo", 1, TASK, False)
        with self.assertRaisesRegex(ProtocolError, "still exists"):
            self.journal.recover("run1")
        with patch("run_supervisor.os.kill", side_effect=ProcessLookupError):
            self.assertEqual(self.journal.recover("run1")["state"], "interrupted")
        self.assertEqual(self.run_loop(Worker(), lambda _: {"action": "stop"}, resume=True)["state"], "stopped")

    def test_private_file_permissions_and_symlink_checks(self):
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        link = self.path.with_name("link.db")
        link.symlink_to(self.path)
        with self.assertRaises(ProtocolError):
            RunJournal(link)

    def test_journal_redacts_url_credentials_query_and_fragment(self):
        action = {**REQUEST, "url": "https://user:password@demo.example.test/api?q=secret#fragment"}
        self.assertEqual(action_summary(action)["url"], "<invalid>")
        action["url"] = "https://demo.example.test/api?q=secret#fragment"
        self.assertEqual(action_summary(action)["url"], "https://demo.example.test/api")


if __name__ == "__main__":
    unittest.main()
