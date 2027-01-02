"""No inference or networking; exercise the research loop's durable decisions."""

from copy import deepcopy
from datetime import date, timedelta
from pathlib import Path
import sys
import sqlite3
import json
import subprocess
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sandbox"))
from agent_protocol import ProtocolError
from research_loop import ResearchLoop, validate_decision
from run_supervisor import RunJournal, supervise


PLAN = {"action": "compare", "hypothesis": "The missing path returns a different status",
        "baseline": {"method": "GET", "url": "https://demo.example.test/api/list"},
        "control": {"method": "GET", "url": "https://demo.example.test/api/missing"},
        "expected": "different_status", "based_on": 0}
FINISH = {"action": "finish", "summary": "Compare the checked statuses; impact is unverified",
          "follow_up": {"question": "Does another path behave the same way?", "task": "Check another path",
                        "why": "Follow the recorded comparison", "accounts_needed": 0}}


class Model:
    def __init__(self, decisions, max_calls=4):
        self.decisions = iter(deepcopy(decisions))
        self.usage, self.contexts = [], []
        self.max_calls = max_calls

    def supervision_settings(self):
        return {"provider": "local_fixture", "model": "research-fixture", "max_calls": self.max_calls,
                "max_reported_tokens": 1000}

    def __call__(self, context):
        self.contexts.append(deepcopy(context))
        self.usage.append({"input_tokens": 10, "output_tokens": 2})
        return next(self.decisions)


class Worker:
    def __init__(self, mode="simulated", statuses=None, deny_at=None, uncertain_at=None):
        self.mode, self.statuses = mode, iter(statuses or [200, 404, 200])
        self.deny_at, self.uncertain_at = deny_at, uncertain_at
        self.actions, self.closed, self.requests = [], False, 0

    def read(self, **_):
        packet = {"assignment_id": 1, "worker": "fixture", "policy_version": 1,
                  "execution_mode": self.mode, "offline_only": self.mode == "simulated"}
        if self.mode == "live":
            packet["live_authorization"] = {"reference": "synthetic test only",
                "expires_on": str(date.today()+timedelta(days=1))}
        return {"execution_mode": self.mode, "packet": packet}

    def action(self, action):
        self.actions.append(action)
        if action["action"] == "stop":
            return {"stopped": True}
        response = {"execution_mode": self.mode, "network_request_sent": False}
        if action["action"] == "note":
            response.update(saved=True, report_id=1)
        else:
            self.requests += 1
            if self.requests == self.uncertain_at:
                raise ProtocolError("Synthetic lost receipt")
            response["allowed"] = self.requests != self.deny_at
            if self.mode == "live" and response["allowed"]:
                response.update(network_request_sent=True, transport_status="completed",
                                http_status=next(self.statuses))
        return {"broker": response, "response_content_untrusted": True}

    def close(self):
        self.closed = True


class ResearchLoopTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "private/runs.db"
        self.journal = RunJournal(self.path)
        self.addCleanup(lambda: self.journal.close())

    def run_loop(self, model, worker=None, **kwargs):
        worker = worker or Worker()
        loop = ResearchLoop(model, self.journal, "research1", kwargs.pop("max_experiments", 2))
        result = supervise(worker, loop, self.journal, "demo", 1, run_id="research1",
            expected_mode=worker.mode, context_reference="synthetic context", **kwargs)
        return result, loop, worker

    def test_real_status_comparison_repeats_baseline_and_keeps_review_boundary(self):
        model = Model([PLAN, FINISH])
        result, loop, worker = self.run_loop(model, Worker("live"))
        self.assertEqual(result["state"], "stopped")
        self.assertEqual([step["action"] for step in worker.actions], ["request"]*3+["note", "stop"])
        self.assertEqual(worker.actions[0], worker.actions[2])
        observed = loop.experiments()[0]["result"]
        self.assertEqual(observed["http_statuses"], [200, 404, 200])
        self.assertEqual(observed["outcome"], "expected")
        self.assertFalse(observed["reviewed"])
        self.assertFalse(observed["security_finding"])
        self.assertEqual(result["model_usage"]["attempts"], 2)
        self.assertEqual(len(model.contexts[1]["task"]["research"]["experiments"]), 1)

    def test_simulation_is_inconclusive_even_if_a_fixture_supplies_statuses(self):
        result, loop, _ = self.run_loop(Model([PLAN, FINISH]))
        self.assertEqual(result["state"], "stopped")
        self.assertEqual(loop.experiments()[0]["result"]["outcome"], "inconclusive")
        self.assertIn("no target HTTP", loop.experiments()[0]["result"]["reason"])

    def test_unstable_baseline_does_not_become_a_difference_claim(self):
        _, loop, _ = self.run_loop(Model([PLAN, FINISH]), Worker("live", [200, 404, 503]))
        observed = loop.experiments()[0]["result"]
        self.assertEqual(observed["outcome"], "inconclusive")
        self.assertNotIn("observed", observed)

    def test_unexpected_relation_is_only_an_unreviewed_observation(self):
        plan = {**PLAN, "expected": "same_status"}
        _, loop, _ = self.run_loop(Model([plan, FINISH]), Worker("live"))
        self.assertEqual(loop.experiments()[0]["result"]["outcome"], "unexpected")
        self.assertFalse(loop.experiments()[0]["result"]["security_finding"])

    def test_resume_uses_saved_control_and_does_not_repeat_completed_baseline(self):
        result, _, first = self.run_loop(Model([PLAN]), max_steps=1)
        self.assertEqual(result["state"], "step_limit")
        self.journal.close()
        self.journal = RunJournal(self.path)
        model = Model([FINISH])
        result, loop, second = self.run_loop(model, resume=True)
        self.assertEqual(result["state"], "stopped")
        self.assertEqual(second.actions[0]["url"], PLAN["control"]["url"])
        self.assertEqual(first.requests + second.requests, 3)
        self.assertEqual(result["model_usage"]["attempts"], 2)
        self.assertEqual(len(loop.experiments()), 1)

    def test_duplicate_pair_and_swapped_pair_stop_before_more_requests(self):
        for swap in (False, True):
            with self.subTest(swap=swap):
                # Each variant gets its own journal and run identity.
                path = Path(self.tmp.name) / f"variant{int(swap)}/runs.db"
                journal = RunJournal(path)
                self.addCleanup(journal.close)
                repeated = {**PLAN, "hypothesis": "A reworded hypothesis", "based_on": 1}
                if swap:
                    repeated.update(baseline=PLAN["control"], control=PLAN["baseline"])
                worker = Worker()
                loop = ResearchLoop(Model([PLAN, repeated]), journal, "variant")
                with self.assertRaisesRegex(ProtocolError, "already tested"):
                    supervise(worker, loop, journal, "demo", 1, run_id="variant")
                self.assertEqual(worker.requests, 3)

    def test_denial_stops_before_repeat_or_followup(self):
        model = Model([PLAN, FINISH])
        result, loop, worker = self.run_loop(model, Worker(deny_at=2))
        self.assertEqual(result["state"], "blocked")
        self.assertEqual(worker.requests, 2)
        self.assertEqual(len(model.contexts), 1)
        self.assertIsNone(loop.finish_decision())

    def test_uncertain_request_cannot_be_replayed(self):
        with self.assertRaises(ProtocolError):
            self.run_loop(Model([PLAN]), Worker(uncertain_at=1))
        fresh = Worker()
        with self.assertRaises(ProtocolError):
            self.run_loop(Model([FINISH]), fresh, resume=True)
        self.assertEqual(fresh.requests, 0)
        self.assertEqual(self.journal.status("research1")["state"], "needs_review")

    def test_expansion_of_experiment_limit_is_rejected_on_resume(self):
        self.run_loop(Model([PLAN]), max_steps=1, max_experiments=1)
        with self.assertRaisesRegex(ProtocolError, "model settings"):
            self.run_loop(Model([FINISH]), resume=True, max_experiments=2)

    def test_generated_requests_do_not_consume_model_call_slots(self):
        result, _, worker = self.run_loop(Model([PLAN, FINISH], max_calls=2))
        self.assertEqual(worker.requests, 3)
        self.assertEqual(result["state"], "stopped")
        self.assertEqual(result["model_usage"]["attempts"], 2)

    def test_invalid_or_unsupported_proposals_never_reach_worker(self):
        invalid = [
            {**PLAN, "baseline": {**PLAN["baseline"], "url": "https://demo.example.test/api?secret=x"}},
            {**PLAN, "control": {"method": "GET", "url": "https://outside.invalid/api"}},
            {**PLAN, "control": {"method": "POST", "url": PLAN["control"]["url"]}},
            {**PLAN, "based_on": 4}, {"action": "shell", "cmd": "read host files"},
            FINISH]
        for index, decision in enumerate(invalid):
            journal = RunJournal(Path(self.tmp.name) / f"invalid{index}/runs.db")
            self.addCleanup(journal.close)
            worker = Worker()
            with self.subTest(index=index), self.assertRaises(ProtocolError):
                supervise(worker, ResearchLoop(Model([decision]), journal, "invalid"),
                          journal, "demo", 1, run_id="invalid")
            self.assertEqual(worker.actions, [])
            self.assertTrue(worker.closed)

    def test_new_hypothesis_cites_prior_completed_comparison(self):
        follow = {**PLAN, "based_on": 1, "control": {"method": "GET",
                  "url": "https://demo.example.test/api/another"}}
        result, loop, worker = self.run_loop(Model([PLAN, follow, FINISH]))
        self.assertEqual(result["state"], "stopped")
        self.assertEqual(worker.requests, 6)
        self.assertEqual(len(loop.experiments()), 2)
        self.assertEqual(loop.experiments()[1]["plan"]["based_on"], 1)

    def test_plan_write_failure_prevents_the_first_request(self):
        model, worker = Model([PLAN]), Worker()
        loop = ResearchLoop(model, self.journal, "research1")
        self.journal.db.execute("CREATE TRIGGER fail_plan BEFORE INSERT ON research_experiments "
            "BEGIN SELECT RAISE(ABORT,'synthetic storage failure'); END")
        with self.assertRaises(sqlite3.DatabaseError):
            supervise(worker, loop, self.journal, "demo", 1, run_id="research1")
        self.assertEqual(worker.actions, [])
        self.assertEqual(self.journal.model_usage("research1")["attempts"], 1)
        self.assertTrue(worker.closed)

    def test_experiment_limit_stops_a_different_extra_pair(self):
        extra = {**PLAN, "based_on": 1, "control": {"method": "GET",
                 "url": "https://demo.example.test/api/extra"}}
        worker = Worker()
        with self.assertRaisesRegex(ProtocolError, "experiment limit"):
            self.run_loop(Model([PLAN, extra]), worker, max_experiments=1)
        self.assertEqual(worker.requests, 3)

    def test_unsupported_task_can_finish_without_an_experiment_or_followup(self):
        result, loop, worker = self.run_loop(Model([{**FINISH, "follow_up": None}]))
        self.assertEqual(result["state"], "stopped")
        self.assertEqual(worker.requests, 0)
        self.assertEqual(loop.experiments(), [])

    def test_operator_status_exposes_saved_plans_and_unreviewed_comparisons(self):
        self.run_loop(Model([PLAN, FINISH]), Worker("live"))
        script = Path(__file__).resolve().parent.parent / "sandbox/run_supervisor.py"
        status = json.loads(subprocess.check_output([sys.executable, str(script), "status", "research1",
                            "--journal", str(self.path)], text=True))
        experiments = status["research"]["experiments"]
        self.assertEqual(experiments[0]["plan"], PLAN)
        self.assertEqual(experiments[0]["result"]["http_statuses"], [200, 404, 200])
        self.assertTrue(status["research"]["results_unreviewed"])


if __name__ == "__main__":
    unittest.main()
