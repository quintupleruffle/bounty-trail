import asyncio
from datetime import date, timedelta
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from mcp import Client, StdioServerParameters


SOURCE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SOURCE / "sandbox"))
from codex_bridge import Bridge, BridgeError, make_server


class CodexBridgeTest(unittest.IsolatedAsyncioTestCase):
    @staticmethod
    def payload(result):
        assert not result.is_error
        return json.loads(result.content[0].text)

    def command(self, *args):
        result = subprocess.run([str(self.root / "bounty-trail"), *args],
                                cwd=self.root, capture_output=True, text=True,
                                check=True)
        return result.stdout.strip()

    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="bt-", dir="/tmp")
        self.root = Path(self.tmp.name)
        for name in ("bounty-trail", "bounty-trail-worker"):
            shutil.copy2(SOURCE / name, self.root / name)
        today = date.today()
        review_until = today + timedelta(days=7)
        policy = self.root / "scope.csv"
        policy.write_text(
            "effect,origin,path_prefix,methods,source,reviewed_on,expires_on\n"
            f"allow,https://demo.example.test,/api,GET|HEAD,synthetic,{today},{review_until}\n"
            f"deny,https://demo.example.test,/api/private,GET|HEAD,synthetic,{today},{review_until}\n")
        self.command("init", "bridge")
        observation = self.command("observe", "bridge", "Synthetic API route").split()[0]
        question = self.command("ask", "bridge", observation,
                                "Is the public route readable?").split()[0]
        self.command("queue", "bridge", question, "3", "0", "Read the route",
                     "Synthetic test")
        self.assignment = self.command("dispatch", "bridge", "worker_one", "0").split()[0]
        self.command("scope-import", "bridge", str(policy))
        self.command("scope-confirm", "bridge", "1", "synthetic brief",
                     str(review_until))
        self.command("broker-budget", "bridge", self.assignment, "2", "2")
        self.command("broker-packet", "bridge", self.assignment)
        self.server = subprocess.Popen(
            [str(self.root / "bounty-trail"), "broker-serve", "bridge", "3", "15"],
            cwd=self.root, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        socket = self.root / ".data" / "broker_socket" / "bounty-trail-broker.sock"
        for _ in range(100):
            if socket.exists():
                break
            await asyncio.sleep(0.02)
        else:
            self.fail("Synthetic broker socket did not appear")

    async def asyncTearDown(self):
        if self.server.poll() is None:
            self.server.terminate()
        self.server.communicate(timeout=5)
        self.tmp.cleanup()

    async def test_tools_use_the_broker(self):
        bridge = Bridge("bridge", self.assignment, self.root)
        async with Client(make_server(bridge)) as client:
            tools = await client.list_tools()
            self.assertEqual({tool.name for tool in tools.tools},
                             {"get_task", "get_status", "propose_request", "save_note"})
            task = await client.call_tool("get_task")
            self.assertEqual(self.payload(task)["packet"]["worker"], "worker_one")
            self.assertTrue(self.payload(task)["recorded_content_untrusted"])
            good = await client.call_tool("propose_request", {
                "method": "GET", "url": "https://demo.example.test/api/list"})
            self.assertTrue(self.payload(good)["allowed"])
            self.assertFalse(self.payload(good)["network_request_sent"])
            denied = await client.call_tool("propose_request", {
                "method": "HEAD", "url": "https://demo.example.test/api/private/1"})
            self.assertFalse(self.payload(denied)["allowed"])
            note = await client.call_tool("save_note", {"text": "The route needs manual review"})
            self.assertTrue(self.payload(note)["saved"])
            status = await client.call_tool("get_status")
            self.assertEqual(self.payload(status)["worker_report_count"], 1)
            self.assertEqual(self.payload(status)["budget"]["used_requests"], 1)
        self.server.wait(timeout=5)

    async def test_invalid_inputs_never_reach_broker(self):
        bridge = Bridge("bridge", self.assignment, self.root)
        with self.assertRaises(BridgeError):
            bridge.request("POST", "https://demo.example.test/api/list")
        with self.assertRaises(BridgeError):
            bridge.request("GET", "https://demo.example.test/api/list\nX")
        with self.assertRaises(BridgeError):
            bridge.note("bad\tline")
        self.assertEqual(bridge.status()["budget"]["used_requests"], 0)
        self.assertEqual(self.command("broker-audit", "bridge", self.assignment), "[]")

    async def test_stdio_server_starts_and_reads_task(self):
        code = ("import sys; from pathlib import Path; "
                f"sys.path.insert(0, {str(SOURCE / 'sandbox')!r}); "
                "from codex_bridge import Bridge, make_server; "
                f"make_server(Bridge('bridge', {self.assignment!r}, "
                f"Path({str(self.root)!r}))).run(transport='stdio')")
        params = StdioServerParameters(command=sys.executable, args=["-c", code])
        async with Client(params) as client:
            task = await client.call_tool("get_task")
            self.assertEqual(self.payload(task)["packet"]["assignment_id"],
                             int(self.assignment[1:]))

    async def test_revocation_stops_a_connected_worker(self):
        bridge = Bridge("bridge", self.assignment, self.root)
        async with Client(make_server(bridge)) as client:
            self.command("broker-revoke", "bridge", self.assignment, "Synthetic stop")
            proposal = await client.call_tool("propose_request", {
                "method": "GET", "url": "https://demo.example.test/api/list"})
            self.assertFalse(self.payload(proposal)["allowed"])
            self.assertFalse(self.payload(proposal)["network_request_sent"])
            status = await client.call_tool("get_status")
            self.assertIn("capability_revoked",
                          self.payload(status)["readiness_blockers"])
            self.assertEqual(self.payload(status)["budget"]["used_requests"], 0)

    async def test_packet_symlink_is_rejected(self):
        bridge = Bridge("bridge", self.assignment, self.root)
        original = bridge.packet.with_suffix(".saved")
        bridge.packet.rename(original)
        bridge.packet.symlink_to(original)
        with self.assertRaises(BridgeError):
            bridge.task()

    async def test_live_broker_rejects_offline_bridge(self):
        self.server.terminate()
        self.server.communicate(timeout=5)
        socket = self.root / ".data" / "broker_socket" / "bounty-trail-broker.sock"
        socket.unlink(missing_ok=True)
        self.server = subprocess.Popen(
            [str(self.root / "bounty-trail"), "broker-serve-live", "bridge", "1", "15"],
            cwd=self.root, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for _ in range(100):
            if socket.exists():
                break
            await asyncio.sleep(0.02)
        else:
            self.fail("Live broker socket did not appear")
        response = Bridge("bridge", self.assignment, self.root).request(
            "GET", "https://demo.example.test/api/list")
        self.assertFalse(response["allowed"])
        self.assertFalse(response["network_request_sent"])
        self.assertEqual(self.command("broker-audit", "bridge", self.assignment), "[]")
        self.assertEqual(Bridge("bridge", self.assignment, self.root).status()[
            "budget"]["used_requests"], 0)

    async def test_nonoffline_packet_is_rejected(self):
        bridge = Bridge("bridge", self.assignment, self.root)
        packet = json.loads(bridge.packet.read_text())
        packet["offline_only"] = False
        bridge.packet.write_text(json.dumps(packet))
        with self.assertRaises(BridgeError):
            bridge.request("GET", "https://demo.example.test/api/list")
        self.assertEqual(self.command("broker-audit", "bridge", self.assignment), "[]")


if __name__ == "__main__":
    unittest.main()
