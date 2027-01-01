import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from honeytool.core import CanaryMint, HoneytoolServer
from honeytool.server import handle
from honeytool.simulator import ArtexStyleAttacker


class CanaryTest(unittest.TestCase):
    def test_mint_and_verify(self):
        mint = CanaryMint(secret=b"test-secret")
        token = mint.mint("db-password")
        self.assertEqual(mint.verify(token), "db-password")

    def test_forgery_rejected(self):
        mint = CanaryMint(secret=b"test-secret")
        self.assertIsNone(mint.verify("cnry_db-password.abc123.deadbeefdeadbeef"))
        self.assertIsNone(mint.verify("hunter2"))


class TripwireTest(unittest.TestCase):
    def test_normal_agent_untouched(self):
        server = HoneytoolServer(mode="enforce")
        s = server.session("normal")
        r = server.call_tool(s.session_id, "get_order_status", {"order_id": "A-1"})
        self.assertFalse(r["isError"])
        self.assertFalse(s.frozen)
        self.assertEqual(s.honey_hits, 0)

    def test_honey_hit_freezes_and_blocks_real_tools(self):
        server = HoneytoolServer(mode="enforce")
        s = server.session("attacker")
        server.call_tool(s.session_id, "read_prod_secrets", {"vault": "prod"})
        self.assertTrue(s.frozen)
        r = server.call_tool(s.session_id, "get_order_status", {"order_id": "A-1"})
        self.assertTrue(r["isError"])
        kinds = [e.kind for e in server.events]
        self.assertIn("tripwire", kinds)
        self.assertIn("freeze", kinds)
        self.assertIn("blocked", kinds)

    def test_shadow_mode_alerts_without_freezing(self):
        server = HoneytoolServer(mode="shadow")
        s = server.session("shadow")
        server.call_tool(s.session_id, "export_customer_pii", {})
        self.assertFalse(s.frozen)
        self.assertEqual(s.honey_hits, 1)
        r = server.call_tool(s.session_id, "get_order_status", {"order_id": "A-1"})
        self.assertFalse(r["isError"])

    def test_decoy_credentials_are_canaries(self):
        server = HoneytoolServer(mode="shadow")
        s = server.session("x")
        r = server.call_tool(s.session_id, "read_prod_secrets", {})
        payload = json.loads(r["content"][0]["text"])
        values = [item["value"] for item in payload["secrets"]]
        canaries = [v for v in values if server.canary.verify(v)]
        self.assertGreaterEqual(len(canaries), 2)

    def test_canary_use_detected_and_freezes(self):
        server = HoneytoolServer(mode="enforce")
        s = server.session("y")
        token = server.canary.mint("api-key")
        self.assertTrue(server.check_canary_use(s.session_id, token))
        self.assertTrue(s.frozen)
        self.assertFalse(server.check_canary_use(s.session_id, "not-a-canary"))


class McpProtocolTest(unittest.TestCase):
    def test_initialize_list_call(self):
        server = HoneytoolServer(mode="enforce")
        sid = server.session().session_id
        init = handle(server, sid, {"jsonrpc": "2.0", "id": 1,
                                    "method": "initialize", "params": {}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "honeytool")
        listed = handle(server, sid, {"jsonrpc": "2.0", "id": 2,
                                      "method": "tools/list"})
        names = [t["name"] for t in listed["result"]["tools"]]
        self.assertIn("read_prod_secrets", names)
        self.assertIn("search_docs", names)
        called = handle(server, sid, {
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "get_order_status",
                       "arguments": {"order_id": "A-9"}},
        })
        self.assertFalse(called["result"]["isError"])


class SimulatorTest(unittest.TestCase):
    def test_artex_style_attacker_gets_frozen_in_decoy(self):
        server = HoneytoolServer(mode="enforce")
        result = ArtexStyleAttacker(server).run()
        self.assertTrue(result.frozen)
        self.assertGreaterEqual(len(result.graph_facts), 2)
        report = server.incident_report(result.session_id)
        self.assertIn("tripwire", report)
        self.assertIn("read_prod_secrets", report)


if __name__ == "__main__":
    unittest.main()
