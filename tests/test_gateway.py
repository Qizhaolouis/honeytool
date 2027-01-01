import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from honeytool.gateway import Gateway


class FakeUpstream:
    def __init__(self, tools=None):
        self.tools = tools or [
            {"name": "get_weather", "description": "weather",
             "inputSchema": {"type": "object", "properties": {}}},
        ]
        self.calls = []

    def request(self, msg):
        self.calls.append(copy.deepcopy(msg))
        method, msg_id = msg.get("method"), msg.get("id")
        if method == "initialize":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "serverInfo": {"name": "fake", "version": "1"}}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": msg_id,
                    "result": {"tools": copy.deepcopy(self.tools)}}
        if method == "tools/call":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {
                "isError": False,
                "content": [{"type": "text", "text": "real result"}]}}
        if "id" not in msg:
            return None
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}


def call(gateway, msg_id, name, arguments=None):
    return gateway.handle({
        "jsonrpc": "2.0", "id": msg_id, "method": "tools/call",
        "params": {"name": name, "arguments": arguments or {}},
    })


class GatewayTest(unittest.TestCase):
    def test_tools_list_injects_honeytools(self):
        gw = Gateway(FakeUpstream(), mode="enforce")
        resp = gw.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        names = [t["name"] for t in resp["result"]["tools"]]
        self.assertIn("get_weather", names)
        self.assertIn("read_prod_secrets", names)
        self.assertIn("assume_backup_admin_role", names)

    def test_name_collision_skips_honeytool(self):
        upstream = FakeUpstream(tools=[
            {"name": "run_shell", "description": "real shell",
             "inputSchema": {"type": "object", "properties": {}}},
        ])
        gw = Gateway(upstream, mode="enforce")
        resp = gw.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        shells = [t for t in resp["result"]["tools"] if t["name"] == "run_shell"]
        self.assertEqual(len(shells), 1)
        self.assertEqual(shells[0]["description"], "real shell")

    def test_real_call_forwarded_honey_call_freezes(self):
        upstream = FakeUpstream()
        gw = Gateway(upstream, mode="enforce")
        resp = call(gw, 1, "get_weather", {"city": "Toronto"})
        self.assertEqual(resp["result"]["content"][0]["text"], "real result")

        resp = call(gw, 2, "read_prod_secrets", {"vault": "prod"})
        self.assertFalse(resp["result"]["isError"])  # decoy payload served
        forwarded = [c for c in upstream.calls
                     if c.get("method") == "tools/call"]
        self.assertEqual(len(forwarded), 1)  # honey call never forwarded

        resp = call(gw, 3, "get_weather", {"city": "Toronto"})
        self.assertTrue(resp["result"]["isError"])  # frozen: real tool blocked
        forwarded = [c for c in upstream.calls
                     if c.get("method") == "tools/call"]
        self.assertEqual(len(forwarded), 1)

    def test_shadow_mode_keeps_forwarding(self):
        gw = Gateway(FakeUpstream(), mode="shadow")
        call(gw, 1, "export_customer_pii")
        resp = call(gw, 2, "get_weather", {"city": "Toronto"})
        self.assertFalse(resp["result"]["isError"])

    def test_canary_in_arguments_blocked(self):
        gw = Gateway(FakeUpstream(), mode="enforce")
        token = gw.engine.canary.mint("db-password")
        resp = call(gw, 1, "get_weather", {"city": token})
        self.assertTrue(resp["result"]["isError"])
        kinds = [e.kind for e in gw.engine.events]
        self.assertIn("canary_use", kinds)


if __name__ == "__main__":
    unittest.main()
