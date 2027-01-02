"""Real broker and Docker; scripted planning, no model or target calls."""

import json
import sqlite3
import sys
from urllib.parse import urlsplit
from unittest.mock import patch
import unittest

import agent_docker_test
from research_loop_test import PLAN, FINISH, Model
from agent_controller import DockerWorker
from agent_protocol import ProtocolError
from research_run import ResearchRunner, program_lock
from run_supervisor import RunJournal


class ResearchDockerTest(agent_docker_test.AgentDockerTest):
    def setUp(self):
        super().setUp()
        self.stop_server()
        (self.root / ".data/broker_socket/bounty-trail-broker.sock").unlink(missing_ok=True)
        self.command("release", "agent", self.assignment, "Prepare orchestrator fixture")
        self.journal = RunJournal(self.root / ".data/runs.db")
        self.addCleanup(lambda: self.journal.close())
        self.runner = ResearchRunner(self.root, self.journal)
        self.addCleanup(self.runner.close)

    def run_research(self, model=None, **kwargs):
        return self.runner.run("agent", kwargs.pop("worker", "worker_one"), self.image,
            model or Model([PLAN, FINISH]), context_reference="synthetic context only",
            run_id=kwargs.pop("run_id", "research_job"), max_experiments=1,
            max_requests=3, per_minute=3, **kwargs)

    def test_dispatch_compare_review_and_run_approved_child(self):
        result = self.run_research()
        self.assertEqual(result["state"], "review")
        assignment = result["assignment"]
        status = json.loads(self.command("broker-status", "agent", assignment))
        self.assertEqual(status["budget"]["used_requests"], 3)
        self.assertFalse(status["assignment_active"])
        self.assertEqual(result["experiments"][0]["result"]["outcome"], "inconclusive")
        self.assertEqual(self.journal.model_usage("research_job")["attempts"], 2)
        proposals = json.loads(self.command("followups", "agent", assignment))
        self.assertEqual(proposals[0]["state"], "pending")
        self.assertEqual(proposals[0]["execution_mode"], "simulated")
        self.assertIn("no target HTTP", proposals[0]["source_note"])
        self.assertIsNone(proposals[0]["child_work"])
        self.command("followup-accept", "agent", result["followup"], "fixture review",
            "Reviewed the simulated comparison; target behavior remains unknown", "3", "0")
        child_model = Model([PLAN, {**FINISH, "follow_up": None}])
        child = self.run_research(child_model, run_id="reviewed_child", worker="worker_two")
        self.assertEqual(child["state"], "review")
        self.assertNotEqual(child["assignment"], assignment)
        packet = json.loads((self.root / ".data/packets" / f'agent-{child["assignment"]}.json').read_text())
        self.assertIn("Reviewed the simulated comparison", packet["observation"]["text"])
        self.assertIn("demo.example.test", json.dumps(packet["observed_assets_unverified"]))
        self.assertEqual(packet["followup_source"]["proposal_id"], proposals[0]["id"])
        self.assertEqual(packet["followup_source"]["assignment_id"], int(assignment[1:]))
        with sqlite3.connect(self.root / ".data/agent.db") as db:
            self.assertEqual(db.execute("SELECT count(*) FROM items WHERE kind='result'").fetchone()[0], 0)
        self.assertFalse((self.root / ".data/broker_socket/bounty-trail-broker.sock").exists())

    def test_checkpoint_reopens_journal_and_reuses_assignment_packet_and_budget(self):
        first = self.run_research(Model([PLAN]), max_steps=1)
        self.assertEqual(first["state"], "step_limit")
        original_packet = (self.root / ".data/packets" / f'agent-{first["assignment"]}.json').read_bytes()
        self.journal.close()
        self.runner.close()
        self.journal = RunJournal(self.root / ".data/runs.db")
        self.runner = ResearchRunner(self.root, self.journal)
        self.addCleanup(self.runner.close)
        second = self.run_research(Model([FINISH]), resume=True)
        self.assertEqual(second["assignment"], first["assignment"])
        self.assertEqual(second["state"], "review")
        self.assertEqual(self.journal.status("research_job")["generation"], 2)
        self.assertEqual(self.journal.model_usage("research_job")["attempts"], 2)
        self.assertEqual((self.root / ".data/packets" / f'agent-{first["assignment"]}.json').read_bytes(), original_packet)
        audit = json.loads(self.command("broker-audit", "agent", first["assignment"]))
        self.assertEqual(len(audit), 3)
        self.assertEqual([urlsplit(item["target_without_query"]).path for item in audit],
            [urlsplit(PLAN["baseline"]["url"]).path, urlsplit(PLAN["control"]["url"]).path,
             urlsplit(PLAN["baseline"]["url"]).path])

    def test_lost_dispatch_receipt_does_not_assign_another_work_item(self):
        command = self.runner.command
        lost = False
        def lose_reply(name, *args):
            nonlocal lost
            response = command(name, *args)
            if name == "dispatch" and not lost:
                lost = True
                raise TimeoutError("Synthetic lost CLI response")
            return response
        with patch.object(self.runner, "command", side_effect=lose_reply), self.assertRaises(TimeoutError):
            self.run_research()
        result = self.run_research(resume=True)
        self.assertEqual(result["state"], "review")
        with sqlite3.connect(self.root / ".data/agent.db") as db:
            self.assertEqual(db.execute("SELECT count(*) FROM assignments").fetchone()[0], 2)
            self.assertEqual(db.execute("SELECT count(*) FROM dispatch_receipts").fetchone()[0], 1)

    def test_uncertain_worker_receipt_blocks_automatic_replay(self):
        class LostReceiptWorker(DockerWorker):
            def action(worker, action):
                response = super().action(action)
                if action["action"] == "request":
                    raise ProtocolError("Synthetic lost worker receipt")
                return response
        with self.assertRaises(ProtocolError):
            self.run_research(worker_factory=LostReceiptWorker)
        with patch("research_run.BrokerProcess") as broker:
            result = self.run_research(resume=True)
        broker.assert_not_called()
        self.assertEqual(result["state"], "needs_review")
        status = json.loads(self.command("broker-status", "agent", result["assignment"]))
        self.assertEqual(status["budget"]["used_requests"], 1)
        self.assertTrue(status["assignment_active"])

    def test_retry_after_followup_commit_does_not_duplicate_or_execute_it(self):
        command = self.runner.command
        def lose_reply(name, *args):
            response = command(name, *args)
            if name == "followup-propose":
                raise TimeoutError("Synthetic lost follow-up receipt")
            return response
        with patch.object(self.runner, "command", side_effect=lose_reply), self.assertRaises(TimeoutError):
            self.run_research()
        model = Model([])
        result = self.run_research(model, resume=True)
        self.assertEqual(result["state"], "review")
        self.assertEqual(model.contexts, [])
        proposals = json.loads(self.command("followups", "agent"))
        self.assertEqual(len(proposals), 1)
        self.assertEqual(proposals[0]["state"], "pending")

    def test_program_lock_blocks_another_orchestrator_before_dispatch(self):
        with program_lock(self.root, "agent"), self.assertRaisesRegex(ProtocolError, "Another orchestrator"):
            self.run_research()
        self.assertEqual(self.journal.db.execute("SELECT count(*) FROM orchestration_jobs").fetchone()[0], 0)

    def test_reviewed_memory_reuses_a_comparison_without_fresh_requests(self):
        first = self.run_research()
        memory_id = first["experiments"][0]["memory_id"]
        self.assertIsNotNone(memory_id)
        records = self.runner.store.run_evidence("research_job")
        self.assertEqual(len(records), 3)
        self.assertTrue(all(r["manifest"]["response"]["audit_id"] is not None for r in records))
        self.runner.store.review(memory_id, "close", "reviewed fixture workflow", "This simulated pair is enough for now")
        self.command("followup-accept", "agent", first["followup"], "fixture handoff",
                     "Reviewed simulated workflow; still no target HTTP evidence", "3", "0")
        second = self.run_research(Model([PLAN, {**FINISH, "follow_up": None}]),
                                   run_id="recalled_job", worker="worker_two")
        self.assertEqual(second["state"], "review")
        self.assertEqual(second["experiments"][0]["result"]["outcome"], "not_run")
        status = json.loads(self.command("broker-status", "agent", second["assignment"]))
        self.assertEqual(status["budget"]["used_requests"], 0)
        self.assertEqual(status["worker_report_count"], 2)
        self.assertEqual(self.command("broker-audit", "agent", second["assignment"]), "[]")
        self.assertEqual(self.journal.model_usage("recalled_job")["attempts"], 2)

    def test_changed_capture_policy_cannot_resume_an_existing_job(self):
        from research_store import ResearchStore
        first = self.run_research(Model([PLAN]), max_steps=1)
        store = ResearchStore(self.root / ".data/research.db", retain_days=1)
        self.addCleanup(store.close)
        runner = ResearchRunner(self.root, self.journal, store)
        with self.assertRaisesRegex(ProtocolError, "settings changed"):
            runner.run("agent", "worker_one", self.image, Model([FINISH]),
                context_reference="synthetic context only", run_id="research_job", max_experiments=1,
                max_requests=3, per_minute=3, resume=True)
        status = json.loads(self.command("broker-status", "agent", first["assignment"]))
        self.assertEqual(status["budget"]["used_requests"], 1)


if __name__ == "__main__":
    names = [name for name in ResearchDockerTest.__dict__ if name.startswith("test_")]
    suite = unittest.TestSuite(ResearchDockerTest(name) for name in names)
    sys.exit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
