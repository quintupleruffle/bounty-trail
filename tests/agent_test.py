import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sandbox"))
from agent_protocol import ProtocolError, decode, validate_action
from agent_controller import run_agent


class FakeWorker:
    def __init__(self):
        self.actions = []
        self.closed = False

    def read(self, **_):
        return {"execution_mode": "simulated", "packet": {"offline_only": True}}

    def action(self, action):
        self.actions.append(action)
        if action["action"] == "stop":
            return {"stopped": True}
        return {"broker": {"allowed": True, "network_request_sent": False}}

    def close(self):
        self.closed = True


class AgentTest(unittest.TestCase):
    def test_model_cannot_select_tools_identity_or_process(self):
        for action in ({"action": "shell", "command": "cat /etc/passwd"},
                       {"action": "request", "method": "POST", "url": "https://a.test/"},
                       {"action": "request", "method": "GET", "url": "https://a.test/",
                        "assignment_id": 2},
                       {"action": "note", "text": "hi", "env": {"PATH": "/tmp"}},
                       {"action": "note", "text": "bad\nline"},
                       {"action": "note", "text": "x" * 501}):
            with self.subTest(action=action), self.assertRaises(ProtocolError):
                validate_action(action)

    def test_duplicate_json_and_nonfinite_values_fail(self):
        for line in ('{"action":"stop","action":"shell"}', '{"x":NaN}'):
            with self.assertRaises(ProtocolError):
                decode(line)

    def test_injected_model_action_stops_before_worker(self):
        worker = FakeWorker()
        with self.assertRaises(ProtocolError):
            run_agent(worker, lambda _: {"action": "shell", "command": "curl anywhere"})
        self.assertEqual(worker.actions, [])
        self.assertTrue(worker.closed)

    def test_step_limit_closes_worker(self):
        worker = FakeWorker()
        result = run_agent(worker, lambda _: {"action": "request", "method": "GET",
                                              "url": "https://a.test/"}, max_steps=2)
        self.assertEqual(result["state"], "step_limit")
        self.assertEqual(len(worker.actions), 2)
        self.assertTrue(worker.closed)

    def test_model_failure_closes_worker(self):
        def failed_model(_):
            raise TimeoutError("Synthetic model timeout")
        worker = FakeWorker()
        with self.assertRaises(TimeoutError):
            run_agent(worker, failed_model)
        self.assertTrue(worker.closed)

    def test_denial_stops_the_loop(self):
        worker = FakeWorker()
        worker.action = lambda _: {"broker": {"allowed": False,
                                              "network_request_sent": False}}
        result = run_agent(worker, lambda _: {"action": "request", "method": "GET",
                                              "url": "https://a.test/"})
        self.assertEqual(result["state"], "blocked")
        self.assertEqual(len(result["steps"]), 1)


if __name__ == "__main__":
    unittest.main()
