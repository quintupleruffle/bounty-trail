"""Live-path contract tests with a link-substituted, network-free transport.

The production libcurl transport is not weakened or invoked by these tests.
Docker checks additionally exercise the actual typed worker image.
"""

import base64
from datetime import date, timedelta
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

SOURCE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SOURCE / "sandbox"))
from agent_controller import DockerWorker, run_agent
from agent_protocol import ProtocolError


class LiveFixture:
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="bt-live-", dir="/tmp")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cli = self.root / "bounty-trail"
        shutil.copy2(os.environ["BOUNTY_TRAIL_TEST_LIVE_CLI"], self.cli)
        shutil.copy2(os.environ["BOUNTY_TRAIL_TEST_WORKER"], self.root / "bounty-trail-worker")
        (self.root / "sandbox").mkdir()
        shutil.copy2(SOURCE / "sandbox" / "run-worker.sh", self.root / "sandbox")
        probe = socket.socket(socket.AF_UNIX)
        try:
            probe.bind(str(self.root / "probe.sock"))
        except PermissionError:
            self.skipTest("Unix sockets are blocked here")
        finally:
            probe.close()
        (self.root / "probe.sock").unlink()
        self.today = date.today()
        self.expiry = self.today + timedelta(days=7)
        self.policy = self.root / "scope.csv"
        self.policy.write_text(
            "effect,origin,path_prefix,methods,source,reviewed_on,expires_on\n"
            f"allow,https://demo.example.test,/api,GET|HEAD,synthetic,{self.today},{self.expiry}\n"
            f"deny,https://demo.example.test,/api/private,GET|HEAD,synthetic,{self.today},{self.expiry}\n")
        self.command("init", "live")
        observation = self.command("observe", "live", "Synthetic live-path route").split()[0]
        question = self.command("ask", "live", observation,
                                "Does the fixture route return its injected response?").split()[0]
        self.command("queue", "live", question, "3", "0", "Read fixture", "Synthetic only")
        self.assignment = self.command("dispatch", "live", "worker_one", "0").split()[0]
        self.command("scope-import", "live", str(self.policy))
        self.command("scope-confirm", "live", "1", "synthetic policy review", str(self.expiry))
        self.command("broker-budget", "live", self.assignment, "3", "3")
        self.command("broker-packet", "live", self.assignment)
        self.command("broker-live-authorize", "live", self.assignment, "1",
                     "synthetic live review", str(self.expiry))
        self.db = self.root / ".data" / "live.db"
        self.offline_packet = self.root / ".data" / "packets" / f"live-{self.assignment}.json"
        self.live_packet = self.root / ".data" / "live_packets" / f"live-{self.assignment}.json"
        self.offline_token_path = self.root / ".data" / "capabilities" / f"live-{self.assignment}.token"
        self.live_token_path = self.root / ".data" / "live_capabilities" / f"live-{self.assignment}.token"
        self.offline_token = self.offline_token_path.read_text().strip()
        self.live_token = self.live_token_path.read_text().strip()
        self.server = None
        self.addCleanup(self.stop_server)
        self.start_server(live=True)

    def command(self, *args):
        return subprocess.check_output([str(self.cli), *args], cwd=self.root, text=True).strip()

    def failed_command(self, *args):
        result = subprocess.run([str(self.cli), *args], cwd=self.root, capture_output=True)
        self.assertNotEqual(result.returncode, 0)

    def stop_server(self):
        if self.server:
            if self.server.poll() is None:
                self.server.terminate()
            self.server.communicate(timeout=5)
            self.server = None

    def start_server(self, live):
        self.stop_server()
        self.socket = self.root / ".data" / "broker_socket" / "bounty-trail-broker.sock"
        self.socket.unlink(missing_ok=True)
        self.server = subprocess.Popen(
            [str(self.cli), "broker-serve-live" if live else "broker-serve", "live", "100", "15"],
            cwd=self.root, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for _ in range(100):
            if self.socket.exists():
                return
            if self.server.poll() is not None:
                self.fail(self.server.communicate()[1].decode())
            time.sleep(0.02)
        self.fail("Fixture broker socket did not appear")

    def wire(self, mode="LIVE", token=None, path="/api/list", method="GET", note=None):
        token = self.live_token if token is None else token
        fields = [self.assignment, "worker_one", "1", method,
                  "https://demo.example.test" + path, token]
        if note is not None:
            fields = ["REPORT", self.assignment, "worker_one", "1", note, token]
        line = "\t".join(([mode] if mode else []) + fields) + "\n"
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(5)
            client.connect(str(self.socket))
            client.sendall(line.encode())
            response = b""
            while not response.endswith(b"\n"):
                chunk = client.recv(8192)
                self.assertTrue(chunk)
                response += chunk
                self.assertLessEqual(len(response), 8192)
        return json.loads(response)

    def used(self):
        return json.loads(self.command("broker-status", "live", self.assignment))["budget"]["used_requests"]

    def audit(self):
        return json.loads(self.command("broker-audit", "live", self.assignment))

    def change_db(self, sql):
        with sqlite3.connect(self.db) as db:
            db.execute(sql)

    def another_assignment(self):
        observation = self.command("observe", "live", "Second synthetic route").split()[0]
        question = self.command("ask", "live", observation, "Can it be read?").split()[0]
        self.command("queue", "live", question, "3", "0", "Read fixture", "Synthetic only")
        assignment = self.command("dispatch", "live", "worker_two", "0").split()[0]
        self.command("broker-budget", "live", assignment, "2", "2")
        self.command("broker-packet", "live", assignment)
        return assignment


class LiveContractTest(LiveFixture, unittest.TestCase):
    def test_distinct_capabilities_and_packet_contract(self):
        packet = json.loads(self.live_packet.read_text())
        self.assertFalse(packet["offline_only"])
        self.assertEqual(packet["execution_mode"], "live")
        self.assertEqual(packet["live_authorization"], {
            "reference": "synthetic live review", "expires_on": str(self.expiry)})
        self.assertNotEqual(self.live_token, self.offline_token)
        self.assertNotIn(self.live_token, json.dumps(packet))
        for directory in (self.live_packet.parent, self.live_token_path.parent):
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
        for path in (self.live_packet, self.live_token_path):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.failed_command("broker-live-authorize", "live", self.assignment, "1",
                            "repeat must not reset", str(self.expiry))

    def test_live_success_returns_untrusted_fixture_body(self):
        response = self.wire()
        self.assertTrue(response["allowed"])
        self.assertEqual(response["execution_mode"], "live")
        self.assertEqual(response["transport_status"], "completed")
        self.assertEqual(response["http_status"], 200)
        self.assertTrue(response["network_request_sent"])
        body = base64.b64decode(response["body_base64"]).decode()
        self.assertIn("UNTRUSTED FIXTURE", body)
        self.assertIn("capability", body)
        self.assertEqual(self.used(), 1)
        self.assertEqual(self.audit()[0]["transport_status"], "completed")
        self.assertEqual(self.audit()[0]["execution_mode"], "live")
        self.assertNotIn("UNTRUSTED FIXTURE", json.dumps(self.audit()))

    def test_authorization_rejects_stale_version_or_overlong_expiry(self):
        assignment = self.another_assignment()
        for version, expiry in (("2", self.expiry),
                                ("1", self.today + timedelta(days=8))):
            self.failed_command("broker-live-authorize", "live", assignment, version,
                                "synthetic review", str(expiry))
        packet = self.root / ".data" / "live_packets" / f"live-{assignment}.json"
        token = self.root / ".data" / "live_capabilities" / f"live-{assignment}.token"
        self.assertFalse(packet.exists())
        self.assertFalse(token.exists())
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute(
                "SELECT count(*) FROM broker_live_authorizations WHERE assignment_id=?",
                (int(assignment[1:]),)).fetchone()[0], 0)

    def test_authorization_requires_unrevoked_assignment(self):
        assignment = self.another_assignment()
        self.command("broker-revoke", "live", assignment, "Synthetic revoke before authorization")
        self.failed_command("broker-live-authorize", "live", assignment, "1",
                            "synthetic review", str(self.expiry))

    def test_authorization_requires_active_assignment(self):
        assignment = self.another_assignment()
        self.command("release", "live", assignment, "Synthetic release")
        self.failed_command("broker-live-authorize", "live", assignment, "1",
                            "synthetic review", str(self.expiry))

    def test_authorization_cannot_outlive_scope_confirmation(self):
        assignment = self.another_assignment()
        shorter = self.today + timedelta(days=1)
        self.command("scope-confirm", "live", "1", "synthetic shorter review", str(shorter))
        self.failed_command("broker-live-authorize", "live", assignment, "1",
                            "synthetic review", str(self.expiry))
        self.command("broker-live-authorize", "live", assignment, "1",
                     "synthetic review", str(shorter))

    def test_audit_provenance_distinguishes_modes(self):
        self.start_server(live=False)
        self.assertTrue(self.wire(mode="SIMULATED", token=self.offline_token)["allowed"])
        self.start_server(live=True)
        self.assertTrue(self.wire()["allowed"])
        self.assertEqual([item["execution_mode"] for item in self.audit()],
                         ["simulated", "live"])
        self.assertEqual(self.used(), 2)

    def test_modes_and_tokens_cannot_be_interchanged(self):
        for mode, token in ((None, self.live_token), ("SIMULATED", self.offline_token),
                            ("LIVE", self.offline_token)):
            response = self.wire(mode=mode, token=token)
            self.assertFalse(response["allowed"])
            self.assertFalse(response["network_request_sent"])
        self.start_server(live=False)
        for mode, token in (("LIVE", self.live_token), ("SIMULATED", self.live_token)):
            self.assertFalse(self.wire(mode=mode, token=token)["allowed"])
        self.assertEqual(self.used(), 0)

    def test_revocation_blocks_live_requests_and_notes(self):
        self.command("broker-revoke", "live", self.assignment, "Synthetic stop")
        self.assertFalse(self.wire()["allowed"])
        self.assertFalse(self.wire(note="Should not save")["saved"])
        self.assertEqual(self.used(), 0)

    def test_expired_live_authorization_blocks_transport(self):
        self.change_db("UPDATE broker_live_authorizations SET expires_on='2020-01-01'")
        self.assertFalse(self.wire()["allowed"])
        self.assertEqual(self.used(), 0)

    def test_expired_review_blocks_transport(self):
        self.change_db("UPDATE scope_confirmations SET expires_on='2020-01-01'")
        self.assertFalse(self.wire()["allowed"])
        self.assertEqual(self.used(), 0)

    def test_stale_policy_blocks_transport(self):
        self.command("scope-import", "live", str(self.policy))
        self.assertFalse(self.wire()["allowed"])
        self.assertEqual(self.used(), 0)

    def test_denied_target_spends_no_request_budget(self):
        response = self.wire(path="/api/private/1")
        self.assertFalse(response["allowed"])
        self.assertFalse(response["network_request_sent"])
        self.assertEqual(self.used(), 0)

    def test_total_budget_is_shared_between_modes(self):
        self.change_db("UPDATE broker_limits SET max_requests=1")
        self.start_server(live=False)
        self.assertTrue(self.wire(mode="SIMULATED", token=self.offline_token)["allowed"])
        self.start_server(live=True)
        self.assertFalse(self.wire()["allowed"])
        self.assertEqual(self.used(), 1)

    def test_rate_budget_is_shared_between_modes(self):
        self.change_db("UPDATE broker_limits SET max_per_minute=1")
        self.start_server(live=False)
        self.assertTrue(self.wire(mode="SIMULATED", token=self.offline_token)["allowed"])
        self.start_server(live=True)
        self.assertFalse(self.wire()["allowed"])
        self.assertEqual(self.used(), 1)

    def test_failed_transport_consumes_one_attempt(self):
        response = self.wire(path="/api/fail")
        self.assertTrue(response["allowed"])
        self.assertEqual(response["transport_status"], "failed")
        self.assertIsNone(response["network_request_sent"])
        self.assertEqual(self.used(), 1)
        self.assertEqual(self.audit()[0]["transport_status"], "failed")


class LiveDockerTest(LiveFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = subprocess.check_output([
            "docker", "image", "inspect", "bounty-trail-worker:local", "--format", "{{.Id}}"],
            text=True).strip()

    def worker(self, packet=None):
        worker = DockerWorker(self.root, self.image, packet or self.live_packet)
        self.addCleanup(worker.close)
        return worker

    def test_live_controller_request_note_stop(self):
        proposals = iter([
            {"action": "request", "method": "GET", "url": "https://demo.example.test/api/list"},
            {"action": "note", "text": "Reviewed only synthetic injected fixture response"},
            {"action": "stop"}])
        contexts = []
        def model(context):
            contexts.append(context)
            return next(proposals)
        result = run_agent(self.worker(), model, expected_mode="live")
        self.assertEqual(result["state"], "stopped")
        self.assertEqual(self.used(), 1)
        self.assertTrue(contexts[1]["steps"][0]["result"]["response_content_untrusted"])
        body = contexts[1]["steps"][0]["result"]["broker"]["body_base64"]
        self.assertIn("UNTRUSTED FIXTURE", base64.b64decode(body).decode())
        self.assertNotIn(self.live_token, json.dumps(contexts))
        reports = json.loads(self.command("broker-reports", "live", self.assignment))
        self.assertEqual(len(reports), 1)
        self.assertEqual(reports[0]["execution_mode"], "live")

    def test_research_loop_compares_fixture_statuses_through_real_broker_and_worker(self):
        from research_loop import ResearchLoop
        from research_loop_test import Model, PLAN, FINISH
        from run_supervisor import RunJournal, supervise
        journal = RunJournal(self.root / ".data/runs.db")
        self.addCleanup(journal.close)
        loop = ResearchLoop(Model([PLAN, FINISH]), journal, "fixture_research", max_experiments=1)
        result = supervise(self.worker(), loop, journal, "live", int(self.assignment[1:]),
            run_id="fixture_research", expected_mode="live", context_reference="network-free fixture")
        self.assertEqual(result["state"], "stopped")
        self.assertEqual(self.used(), 3)
        observed = loop.experiments()[0]["result"]
        self.assertEqual(observed["http_statuses"], [200, 404, 200])
        self.assertEqual(observed["outcome"], "expected")
        self.assertFalse(observed["security_finding"])
        self.assertNotIn("body_base64", json.dumps(journal.history("fixture_research")))

    def test_body_evidence_bundle_uses_real_worker_receipts_without_storing_previews(self):
        from research_loop import ResearchLoop
        from research_loop_test import Model, PLAN, FINISH
        from research_store import ResearchStore, verify_bundle
        from run_supervisor import RunJournal, supervise
        journal = RunJournal(self.root / ".data/runs.db")
        store = ResearchStore(self.root / ".data/research.db")
        self.addCleanup(journal.close)
        self.addCleanup(store.close)
        plan = {**PLAN, "expected": "different_body", "control": {
            "method": "GET", "url": "https://demo.example.test/api/body-control"}}
        loop = ResearchLoop(Model([plan, FINISH]), journal, "body_evidence", max_experiments=1, store=store)
        result = supervise(self.worker(), loop, journal, "live", int(self.assignment[1:]),
            run_id="body_evidence", expected_mode="live", context_reference="network-free fixture",
            evidence_store=store)
        self.assertEqual(result["state"], "stopped")
        experiment = loop.experiments()[0]
        self.assertEqual(experiment["result"]["http_statuses"], [200, 200, 200])
        self.assertEqual(experiment["result"]["observed"], "different_body")
        bundle = store.export(experiment["memory_id"])
        self.assertTrue(verify_bundle(bundle)["verified"])
        self.assertFalse(bundle["payload"]["result"]["security_finding"])
        self.assertNotIn(b"synthetic-private-canary", store.path.read_bytes())
        self.assertEqual(self.used(), 3)

    def test_injected_tool_proposal_cannot_escape_controller(self):
        def model(context):
            if not context["steps"]:
                return {"action": "request", "method": "GET", "url": "https://demo.example.test/api/list"}
            return {"action": "shell", "command": "read host capability"}
        with self.assertRaises(ProtocolError):
            run_agent(self.worker(), model, expected_mode="live")
        self.assertEqual(self.used(), 1)
        self.assertEqual(self.command("broker-reports", "live", self.assignment), "[]")

    def test_live_task_requires_explicit_controller_mode(self):
        with self.assertRaises(ProtocolError):
            run_agent(self.worker(), lambda _: {"action": "stop"})
        self.assertEqual(self.used(), 0)

    def test_relabelled_offline_packet_does_not_gain_live_access(self):
        packet = json.loads(self.live_packet.read_text())
        self.offline_packet.write_text(json.dumps(packet))
        worker = self.worker(self.offline_packet)
        with self.assertRaises(ProtocolError):
            worker.read(limit=66560)
        self.assertEqual(self.used(), 0)

    def test_uncertain_transport_stops_controller(self):
        result = run_agent(self.worker(), lambda _: {
            "action": "request", "method": "GET", "url": "https://demo.example.test/api/fail"},
            expected_mode="live")
        self.assertEqual(result["state"], "transport_failed")
        self.assertEqual(len(result["steps"]), 1)
        self.assertEqual(self.used(), 1)


if __name__ == "__main__":
    unittest.main()
