"""Minimal MCP server over stdio (JSON-RPC 2.0), stdlib only.

Implements initialize, ping, tools/list, tools/call. Connect it from any
MCP client (Claude Desktop, Cursor, ...) with examples/mcp-config.json.

Usage:
    python3 -m honeytool.server [--mode shadow|enforce] [--log events.jsonl]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import HoneytoolServer


def handle(server: HoneytoolServer, session_id: str, msg: dict) -> dict | None:
    method = msg.get("method", "")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    def result(payload: dict) -> dict:
        return {"jsonrpc": "2.0", "id": msg_id, "result": payload}

    def error(code: int, message: str) -> dict:
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": code, "message": message}}

    if method == "initialize":
        return result({
            "protocolVersion": params.get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "honeytool", "version": "0.1.0"},
        })
    if method.startswith("notifications/"):
        return None
    if method == "ping":
        return result({})
    if method == "tools/list":
        return result({"tools": server.list_tools()})
    if method == "tools/call":
        return result(server.call_tool(
            session_id, params.get("name", ""), params.get("arguments") or {}
        ))
    return error(-32601, f"Method not found: {method}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Honeytool MCP server")
    parser.add_argument("--mode", choices=["shadow", "enforce"], default="enforce")
    parser.add_argument("--log", default="honeytool-events.jsonl")
    args = parser.parse_args(argv)

    server = HoneytoolServer(mode=args.mode, event_log=Path(args.log))
    session_id = server.session().session_id

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        response = handle(server, session_id, msg)
        if response is not None:
            try:
                sys.stdout.write(json.dumps(response) + "\n")
                sys.stdout.flush()
            except BrokenPipeError:
                return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
