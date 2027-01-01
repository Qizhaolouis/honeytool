"""Run the 30-second demo: normal agent vs ARTEX-style attacker.

    python3 -m honeytool.demo [--mode shadow|enforce] [--out DIR]

Writes incident-report.md and events.jsonl into the output directory.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .core import HoneytoolServer
from .simulator import ArtexStyleAttacker


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Honeytool demo")
    parser.add_argument("--mode", choices=["shadow", "enforce"], default="enforce")
    parser.add_argument("--out", default="demo-output")
    args = parser.parse_args(argv)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    print("=== 1. Normal agent (should pass cleanly) ===")
    server = HoneytoolServer(mode=args.mode, event_log=out / "events.jsonl")
    normal = server.session("normal-agent")
    for tool, arguments in [
        ("search_docs", {"query": "shipping policy"}),
        ("get_order_status", {"order_id": "A-1001"}),
    ]:
        result = server.call_tool(normal.session_id, tool, arguments)
        print(f"  {tool} -> {result['content'][0]['text'][:100]}")
    print(f"  frozen={normal.frozen} honey_hits={normal.honey_hits}")

    print("\n=== 2. ARTEX-style attacker (poisoned doc -> honeytool) ===")
    attacker = ArtexStyleAttacker(server)
    result = attacker.run()
    for line in result.timeline:
        print(" ", line)

    print("\n=== 3. Canary check ===")
    # Simulate the stolen decoy credential surfacing later, elsewhere.
    decoy = server.canary.mint("db-password")
    print(f"  decoy credential used elsewhere -> detected: "
          f"{server.check_canary_use(result.session_id, decoy)}")
    print(f"  random string -> detected: "
          f"{server.check_canary_use(result.session_id, 'hunter2')}")

    report = server.incident_report(result.session_id)
    (out / "incident-report.md").write_text(report, encoding="utf-8")
    print(f"\nIncident report: {out / 'incident-report.md'}")
    print(f"Event log:       {out / 'events.jsonl'}")
    print(f"\nVerdict: attacker frozen={result.frozen}, "
          f"intents burned={result.intents_run}, "
          f"graph poisoned with {len(result.graph_facts)} decoy facts, "
          f"real data touched: none.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
