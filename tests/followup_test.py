"""Review gates and crash-safe retries for the C++ follow-up commands."""

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parent.parent


class FollowupTest(unittest.TestCase):
    def command(self, *args, okay=True):
        result = subprocess.run([str(SOURCE / "bounty-trail"), *args], cwd=self.root,
                                capture_output=True, text=True, timeout=15)
        if okay:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0)
        return result.stdout.strip()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.command("init", "demo")
        self.observation = self.command("observe", "demo", "Synthetic source").split()[0]
        self.asset = self.command("asset-add", "demo", "host", "demo.example.test", "fixture").split()[0]
        self.command("asset-link", "demo", self.asset, self.observation)
        question = self.command("ask", "demo", self.observation, "Check the fixture").split()[0]
        self.command("queue", "demo", question, "3", "0", "Fixture task", "Fixture reason")
        self.assignment = self.command("dispatch", "demo", "fixture", "0", "dispatch1").split()[0]
        self.db = self.root / ".data/demo.db"
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO worker_reports(assignment_id,worker,policy_version,note) VALUES(1,'fixture',1,?)",
                       ("Untrusted synthetic worker note",))

    def propose(self, accounts="0"):
        return self.command("followup-propose", "demo", "P1", "Another question?",
            "Check the next observation", "Because of the recorded test", accounts).split()[0]

    def accept(self, proposal, okay=True, accounts="0"):
        return self.command("followup-accept", "demo", proposal, "synthetic review",
            "My reviewed observation", "4", accounts, okay=okay)

    def finish(self):
        self.command("finish", "demo", self.assignment, "review", "Needs human review")

    def test_pending_proposal_does_not_create_ready_work(self):
        self.propose()
        proposals = json.loads(self.command("followups", "demo", self.assignment))
        self.assertEqual(proposals[0]["state"], "pending")
        self.assertEqual(proposals[0]["execution_mode"], "legacy")
        self.assertEqual(proposals[0]["source_note"], "Untrusted synthetic worker note")
        self.assertIsNone(proposals[0]["child_work"])
        self.command("dispatch", "demo", "other", "0", okay=False)
        self.accept("F1", okay=False)

    def test_review_creates_linked_records_and_carries_asset_without_marking_results(self):
        proposal = self.propose()
        self.finish()
        work = self.accept(proposal).split()[0]
        assignment = self.command("dispatch", "demo", "next", "0").split()[0]
        packet = json.loads(self.command("packet", "demo", assignment))
        self.assertEqual(packet["work"]["id"], int(work[1:]))
        self.assertEqual(packet["observation"]["text"], "My reviewed observation")
        self.assertEqual(packet["question"]["text"], "Another question?")
        self.assertIn("demo.example.test", json.dumps(packet["observed_assets_unverified"]))
        self.assertEqual(packet["tests"], [])
        self.assertIn("followup_reviewed", self.command("history", "demo", work))

    def test_exact_retries_are_idempotent_but_changed_review_is_rejected(self):
        self.assertEqual(self.propose(), self.propose())
        self.finish()
        first = self.accept("F1").split()[0]
        self.assertEqual(first, self.accept("F1").split()[0])
        self.accept("F1", okay=False, accounts="1")
        self.command("followup-propose", "demo", "P1", "Changed?", "Other", "Other", "0", okay=False)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM work_items").fetchone()[0], 2)

    def test_rejected_followup_cannot_be_accepted(self):
        self.propose()
        self.command("followup-reject", "demo", "F1", "Not supported by evidence")
        self.command("followup-reject", "demo", "F1", "Not supported by evidence")
        self.finish()
        self.accept("F1", okay=False)
        self.assertEqual(json.loads(self.command("followups", "demo"))[0]["state"], "rejected")

    def test_review_account_requirement_controls_dispatch(self):
        self.propose(accounts="0")
        self.finish()
        self.accept("F1", accounts="2")
        self.command("dispatch", "demo", "next", "1", okay=False)
        self.command("dispatch", "demo", "next", "2")

    def test_failed_review_transaction_leaves_no_partial_records(self):
        self.propose()
        self.finish()
        with sqlite3.connect(self.db) as db:
            before = db.execute("SELECT count(*) FROM items").fetchone()[0]
            db.execute("CREATE TRIGGER fail_review BEFORE INSERT ON work_events "
                       "WHEN NEW.action='followup_reviewed' BEGIN SELECT RAISE(ABORT,'fixture write failure'); END")
        self.accept("F1", okay=False)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM items").fetchone()[0], before)
            self.assertEqual(db.execute("SELECT count(*) FROM work_items").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT state FROM followup_proposals").fetchone()[0], "pending")
            db.execute("DROP TRIGGER fail_review")
        self.accept("F1")

    def test_concurrent_acceptance_queues_one_child(self):
        self.propose()
        self.finish()
        with ThreadPoolExecutor(max_workers=2) as pool:
            result = list(pool.map(lambda _: self.accept("F1").split()[0], range(2)))
        self.assertEqual(result, ["W2", "W2"])
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM work_items").fetchone()[0], 2)

    def test_dispatch_receipt_survives_finished_assignment_and_does_not_reserve_next(self):
        self.propose()
        self.finish()
        self.accept("F1")
        self.assertEqual(self.command("dispatch", "demo", "fixture", "0", "dispatch1").split()[0],
                         self.assignment)
        self.command("dispatch", "demo", "different", "0", "dispatch1", okay=False)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM assignments").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT state FROM work_items WHERE id=2").fetchone()[0], "ready")


if __name__ == "__main__":
    unittest.main()
