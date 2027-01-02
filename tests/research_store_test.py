"""Evidence capture and memory checks, using synthetic responses only."""

import base64
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from research_loop_test import Model, Worker, PLAN, FINISH
from agent_protocol import ProtocolError
from research_loop import ResearchLoop
from research_protocol import digest
from research_store import ResearchStore, scope_of, verify_bundle
from run_supervisor import RunJournal, supervise


SOURCE = Path(__file__).resolve().parent.parent


class BodyWorker(Worker):
    def __init__(self, *, bodies=None, truncated=None, **kwargs):
        super().__init__(**kwargs)
        self.bodies = iter(bodies or [b"baseline", b"control", b"baseline"])
        self.truncated = iter(truncated or [False]*3)

    def action(self, action):
        response = super().action(action)
        if action["action"] == "request" and self.mode == "live" and response["broker"]["allowed"]:
            body = next(self.bodies)
            response["broker"].update(body_base64=base64.b64encode(body).decode(), body_bytes=len(body),
                truncated=next(self.truncated), peer_ip="203.0.113.10", content_type="text/plain", audit_id=self.requests)
        return response


class ResearchStoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.journal = RunJournal(self.root / ".data/runs.db")
        self.addCleanup(self.journal.close)
        self.clock = datetime.now(timezone.utc)
        self.store = ResearchStore(self.root / ".data/research.db", now=lambda: self.clock)
        self.addCleanup(lambda: self.store.close())

    def run_loop(self, run_id="source", plan=None, model=None, worker=None, program="demo", **kwargs):
        worker = worker or BodyWorker(mode="live")
        loop = ResearchLoop(model or Model([plan or PLAN, FINISH]), self.journal, run_id,
                            max_experiments=1, store=self.store)
        result = supervise(worker, loop, self.journal, program, 1, run_id=run_id,
            expected_mode=worker.mode, context_reference="synthetic evidence only", evidence_store=self.store, **kwargs)
        return result, loop, worker

    def test_capture_binds_requests_to_audit_ids_and_keeps_bodies_out_by_default(self):
        _, loop, _ = self.run_loop()
        experiment = loop.experiments()[0]
        records = self.store.run_evidence("source")
        self.assertEqual(len(records), 3)
        self.assertEqual([r["manifest"]["response"]["audit_id"] for r in records], [1, 2, 3])
        self.assertEqual(records[0]["manifest"]["binding"]["principal"], "anonymous")
        self.assertEqual(records[0]["manifest"]["response"]["peer_ip"], "203.0.113.10")
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM evidence WHERE preview IS NOT NULL").fetchone()[0], 0)
        self.assertNotIn("body_base64", json.dumps(self.journal.history("source")))
        self.assertEqual(self.store.memory(experiment["memory_id"])["state"], "unreviewed")

    def test_complete_body_comparison_uses_captured_digests(self):
        _, loop, _ = self.run_loop(plan={**PLAN, "expected": "different_body"},
                                  worker=BodyWorker(mode="live", statuses=[200]*3))
        result = loop.experiments()[0]["result"]
        self.assertEqual(result["observed"], "different_body")
        self.assertEqual(result["outcome"], "expected")
        self.assertFalse(result["security_finding"])
        self.assertEqual(len(result["evidence_ids"]), 3)

    def test_truncated_or_changing_baseline_body_is_inconclusive(self):
        for number, worker in enumerate((
                BodyWorker(mode="live", statuses=[200]*3, truncated=[False, True, False]),
                BodyWorker(mode="live", statuses=[200]*3, bodies=[b"first", b"control", b"changed"]))):
            with self.subTest(number=number):
                _, loop, _ = self.run_loop(f"unstable{number}", plan={**PLAN, "expected": "same_body"}, worker=worker)
                self.assertEqual(loop.experiments()[0]["result"]["outcome"], "inconclusive")
                with self.assertRaises(ProtocolError):
                    self.store.review(loop.experiments()[0]["memory_id"], "close", "fixture", "Not enough evidence")

    def test_preview_capture_needs_approval_and_redacts_before_storage(self):
        with self.assertRaises(ProtocolError):
            ResearchStore(self.root / ".data/not-approved.db", capture_previews=True)
        self.store.close()
        self.store = ResearchStore(self.root / ".data/research.db", capture_previews=True,
            review_reference="okay to retain these fixture previews", redactions=["never-store-this-secret"], now=lambda: self.clock)
        body = b'fixture token=never-store-this-secret'
        _, loop, _ = self.run_loop(worker=BodyWorker(mode="live", bodies=[body]*3))
        identifier = loop.experiments()[0]["result"]["evidence_ids"][0]
        record = self.store.evidence(identifier, include_preview=True)
        self.assertIn(b"[redacted]", base64.b64decode(record["preview_base64"]))
        self.assertTrue(record["manifest"]["response"]["redacted"])
        self.assertNotIn(b"never-store-this-secret", self.store.path.read_bytes())
        self.assertNotIn(base64.b64encode(body), self.journal.path.read_bytes())
        default = self.store.export(loop.experiments()[0]["memory_id"])
        self.assertTrue(all("preview_base64" not in r for r in default["payload"]["records"]))
        explicit = self.store.export(loop.experiments()[0]["memory_id"], include_previews=True)
        self.assertTrue(verify_bundle(explicit)["verified"])

    def test_expiry_removes_previews_and_prevents_reuse(self):
        self.store.close()
        self.store = ResearchStore(self.root / ".data/research.db", capture_previews=True,
            review_reference="synthetic preview review", retain_days=1, now=lambda: self.clock)
        _, loop, _ = self.run_loop()
        identifier = loop.experiments()[0]["memory_id"]
        self.store.review(identifier, "close", "checked fixture", "This exact comparison is enough for now")
        memory = self.store.memory(identifier)
        self.clock += timedelta(days=2)
        self.assertEqual(self.store.prune(), 3)
        self.assertIsNone(self.store.reusable(memory["scope"], PLAN))
        self.assertTrue(self.store.memory(identifier)["expired"])
        self.assertTrue(verify_bundle(self.store.export(identifier))["verified"])
        with self.assertRaises(ProtocolError):
            self.store.review(identifier, "close", "fixture", "Old data")

    def test_evidence_or_preview_tampering_fails_integrity_checks(self):
        _, loop, _ = self.run_loop()
        identifier = loop.experiments()[0]["result"]["evidence_ids"][0]
        row = self.store.db.execute("SELECT payload FROM evidence WHERE id=?", (identifier,)).fetchone()
        payload = json.loads(row[0]); payload["response"]["http_status"] = 201
        self.store.db.execute("UPDATE evidence SET payload=? WHERE id=?", (json.dumps(payload), identifier))
        with self.assertRaisesRegex(ProtocolError, "checksum"):
            self.store.evidence(identifier)

    def test_long_preview_retention_does_not_extend_reuse_beyond_seven_days(self):
        self.store.close()
        self.store = ResearchStore(self.root / ".data/research.db", retain_days=30, now=lambda: self.clock)
        _, loop, _ = self.run_loop()
        identifier = loop.experiments()[0]["memory_id"]
        memory = self.store.review(identifier, "close", "fixture review", "Exact pair only")
        self.clock += timedelta(days=8)
        self.assertFalse(self.store.evidence(memory["evidence_ids"][0])["expired"])
        self.assertTrue(self.store.memory(identifier)["expired"])
        self.assertIsNone(self.store.reusable(memory["scope"], PLAN))

    def test_offline_verification_recomputes_the_result_and_never_connects(self):
        _, loop, _ = self.run_loop()
        bundle = self.store.export(loop.experiments()[0]["memory_id"])
        with patch("socket.socket", side_effect=AssertionError("No network")):
            result = verify_bundle(bundle)
        self.assertTrue(result["verified"])
        self.assertEqual(result["network_requests_sent"], 0)
        self.assertFalse(result["security_finding"])
        changed = deepcopy(bundle)
        changed["payload"]["result"]["outcome"] = "unexpected"
        changed["sha256"] = digest(changed["payload"])
        with self.assertRaises(ProtocolError):
            verify_bundle(changed)
        for malformed in ({}, {"payload": [], "sha256": digest([])}):
            with self.subTest(malformed=malformed), self.assertRaises(ProtocolError):
                verify_bundle(malformed)

    def test_write_failure_before_transport_blocks_the_request(self):
        worker = BodyWorker(mode="live")
        with patch.object(self.store, "prepare", side_effect=sqlite3.OperationalError("full")), \
                self.assertRaises(sqlite3.DatabaseError):
            self.run_loop(worker=worker)
        self.assertEqual(worker.requests, 0)
        self.assertEqual(self.journal.status("source")["state"], "needs_review")

    def test_lost_evidence_receipt_keeps_the_run_uncertain(self):
        worker = BodyWorker(mode="live")
        with patch.object(self.store, "complete", side_effect=sqlite3.OperationalError("full")), \
                self.assertRaises(sqlite3.DatabaseError):
            self.run_loop(worker=worker)
        self.assertEqual(worker.requests, 1)
        self.assertEqual(self.journal.status("source")["state"], "needs_review")
        self.assertEqual(self.store.run_evidence("source")[0]["state"], "prepared")

    def test_memory_write_retry_does_not_repeat_the_captured_requests(self):
        worker = BodyWorker(mode="live")
        with patch.object(self.store, "remember", side_effect=sqlite3.OperationalError("full")), \
                self.assertRaises(sqlite3.DatabaseError):
            self.run_loop(worker=worker)
        self.assertEqual(worker.requests, 3)
        self.assertEqual(self.journal.status("source")["state"], "failed")
        _, loop, fresh = self.run_loop(model=Model([FINISH]), resume=True)
        self.assertEqual(fresh.requests, 0)
        self.assertIsNotNone(loop.experiments()[0]["memory_id"])

    def test_only_reviewed_memory_suppresses_a_cross_run_duplicate(self):
        _, source, _ = self.run_loop()
        _, _, unreviewed = self.run_loop("before_review")
        self.assertEqual(unreviewed.requests, 3)
        identifier = source.experiments()[0]["memory_id"]
        self.store.review(identifier, "close", "checked exact fixture pair", "Keep the observed status difference")
        model = Model([PLAN, FINISH])
        result, recalled, worker = self.run_loop("after_review", model=model)
        self.assertEqual(worker.requests, 0)
        self.assertEqual(result["state"], "stopped")
        self.assertEqual(result["model_usage"]["attempts"], 2)
        self.assertEqual([action["action"] for action in worker.actions], ["note", "note", "stop"])
        self.assertEqual(recalled.experiments()[0]["result"]["outcome"], "not_run")
        self.assertEqual(recalled.experiments()[0]["memory_id"], identifier)

    def test_memory_does_not_cross_program_policy_mode_identity_or_metric(self):
        _, loop, _ = self.run_loop()
        identifier = loop.experiments()[0]["memory_id"]
        memory = self.store.review(identifier, "close", "checked fixture", "Just this status pair")
        changes = {"program": "other", "policy_version": 2, "policy_fingerprint": "0"*64,
                   "execution_mode": "simulated", "principal": "owned_session"}
        for key, value in changes.items():
            with self.subTest(key=key):
                self.assertIsNone(self.store.reusable({**memory["scope"], key: value}, PLAN))
        self.assertIsNone(self.store.reusable(memory["scope"], {**PLAN, "expected": "different_body"}))
        self.assertEqual(self.store.search("other"), [])

    def changed_evidence(self, memory, status):
        old = self.store.evidence(memory["evidence_ids"][0])["manifest"]
        binding = {**old["binding"], "run_id": "changed_condition"}
        identifier = self.store.prepare(binding, 1000, {"action": "request", **PLAN["baseline"]})
        self.store.complete(identifier, {"broker": {"allowed": True, "execution_mode": "live",
            "network_request_sent": True, "transport_status": "completed", "http_status": status}})
        return identifier

    def test_reopening_requires_changed_bound_evidence_and_invalidates_old_closure(self):
        _, loop, _ = self.run_loop()
        identifier = loop.experiments()[0]["memory_id"]
        memory = self.store.review(identifier, "close", "checked fixture", "Closed exact comparison")
        with self.assertRaises(ProtocolError):
            self.store.review(identifier, "keep_open", "because", "No new data")
        evidence = self.changed_evidence(memory, 503)
        self.store.reopen(identifier, evidence, "new fixture response", "Baseline status changed")
        self.assertIsNone(self.store.reusable(memory["scope"], PLAN))
        self.assertTrue(self.store.memory(identifier)["invalidated"])
        with self.assertRaises(ProtocolError):
            self.store.review(identifier, "close", "old check", "Cannot reuse the old snapshot")
        _, _, worker = self.run_loop("reopened_run")
        self.assertEqual(worker.requests, 3)

    def test_new_id_without_a_changed_observation_does_not_reopen(self):
        _, loop, _ = self.run_loop()
        identifier = loop.experiments()[0]["memory_id"]
        memory = self.store.review(identifier, "close", "checked fixture", "Closed exact comparison")
        evidence = self.changed_evidence(memory, 200)
        with self.assertRaises(ProtocolError):
            self.store.reopen(identifier, evidence, "same fixture", "No actual change")

    def test_cli_search_review_export_and_offline_verify(self):
        _, loop, _ = self.run_loop()
        identifier = loop.experiments()[0]["memory_id"]
        script = str(SOURCE / "sandbox/research_data.py")
        prefix = [sys.executable, script, "--project-root", str(self.root)]
        memories = json.loads(subprocess.check_output([*prefix, "memory", "demo", "--query", "missing"], text=True))
        self.assertEqual(memories[0]["id"], identifier)
        subprocess.check_output([*prefix, "review", f"M{identifier}", "close", "checked fixture", "Exact pair only"])
        output = self.root / "exports/proof.json"
        subprocess.check_output([*prefix, "export", f"M{identifier}", str(output)])
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        result = json.loads(subprocess.check_output([sys.executable, script, "verify", str(output)], cwd=self.root, text=True))
        self.assertTrue(result["verified"])
        saved = output.read_bytes()
        failed = subprocess.run([*prefix, "export", f"M{identifier}", str(output)], capture_output=True)
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual(output.read_bytes(), saved)

    def test_redaction_expansion_stays_bounded(self):
        self.store.close()
        self.store = ResearchStore(self.root / ".data/research.db", capture_previews=True,
            review_reference="synthetic preview review", redactions=["x"], now=lambda: self.clock)
        _, loop, _ = self.run_loop(worker=BodyWorker(mode="live", bodies=[b"x"*4096]*3))
        identifier = loop.experiments()[0]["result"]["evidence_ids"][0]
        record = self.store.evidence(identifier, include_preview=True)
        captured = base64.b64decode(record["preview_base64"])
        self.assertEqual(len(captured), 4096)
        self.assertNotIn(b"x", captured)
        self.assertTrue(record["manifest"]["response"]["capture_truncated"])

    def test_cli_prune_reports_previews_removed_on_open(self):
        self.store.close()
        self.clock -= timedelta(days=2)
        self.store = ResearchStore(self.root / ".data/research.db", capture_previews=True,
            review_reference="synthetic preview review", retain_days=1, now=lambda: self.clock)
        self.run_loop()
        script = str(SOURCE / "sandbox/research_data.py")
        result = json.loads(subprocess.check_output([sys.executable, script, "--project-root", str(self.root),
                                                    "prune"], text=True))
        self.assertEqual(result["expired_previews_removed"], 3)
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM evidence WHERE preview IS NOT NULL").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
