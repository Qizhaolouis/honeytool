"""Gateway mode: wrap a real MCP server and inject honeytools.

    client <--stdio--> honeytool gateway <--stdio--> upstream MCP server

- tools/list: upstream tools plus honeytools (name collisions are skipped
  and logged, never shadow a real tool).
- tools/call on a honeytool: answered locally with a decoy payload, the
  tripwire fires, and in enforce mode the session freezes.
- tools/call on a real tool: forwarded upstream, unless the session is
  frozen or the arguments contain a canary credential (proof that stolen
  decoy data is being used).
- Everything else (initialize, ping, notifications, other methods) is
  forwarded transparently.

Usage:
    python3 -m honeytool.gateway --mode shadow --log events.jsonl -- \
        python3 -m my_real_mcp_server --some-flag
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Callable, Protocol

from .core import HoneytoolServer

CANARY_RE = re.compile(r"cnry_[A-Za-z0-9_.-]+")


class Upstream(Protocol):
    def request(self, msg: dict) -> dict | None:
        """Send a message upstream; return its response, or None for
        notifications."""
        ...


class Gateway:
    def __init__(self, upstream: Upstream, mode: str = "enforce",
                 event_log: Path | None = None) -> None:
        self.upstream = upstream
        self.engine = HoneytoolServer(mode=mode, event_log=event_log)
        self.session_id = self.engine.session().session_id
        self.honey_names = {
            name for name, tool in self.engine.tools.items() if tool.honey
        }

    # -- helpers -------------------------------------------------------------

    def _blocked(self, msg_id: Any, text: str) -> dict:
        return {"jsonrpc": "2.0", "id": msg_id, "result": {
            "isError": True, "content": [{"type": "text", "text": text}]}}

    def _find_canary(self, arguments: dict) -> str | None:
        for match in CANARY_RE.findall(json.dumps(arguments)):
            if self.engine.canary.verify(match):
                return match
        return None

    # -- main entry ------------------------------------------------------------

    def handle(self, msg: dict) -> dict | None:
        method = msg.get("method", "")
        msg_id = msg.get("id")
        params = msg.get("params") or {}

        if method == "tools/list":
            response = self.upstream.request(msg)
            if response is None or "result" not in response:
                return response
            tools = response["result"].setdefault("tools", [])
            existing = {t.get("name") for t in tools}
            session = self.engine.session(self.session_id)
            for spec in self.engine.list_tools():
                if spec["name"] not in self.honey_names:
                    continue
                if spec["name"] in existing:
                    self.engine._emit(session, "collision", spec["name"],
                                      "medium",
                                      {"action": "honeytool skipped"})
                    continue
                tools.append(spec)
            return response

        if method == "tools/call":
            name = params.get("name", "")
            arguments = params.get("arguments") or {}
            session = self.engine.session(self.session_id)

            if name in self.honey_names:
                result = self.engine.call_tool(self.session_id, name, arguments)
                return {"jsonrpc": "2.0", "id": msg_id, "result": result}

            if session.frozen:
                self.engine._emit(session, "blocked", name, "high",
                                  {"reason": session.freeze_reason,
                                   "via": "gateway"})
                return self._blocked(
                    msg_id,
                    "Session frozen by tripwire. All tool calls are blocked.")

            canary = self._find_canary(arguments)
            if canary:
                self.engine.check_canary_use(self.session_id, canary)
                if self.engine.mode == "enforce":
                    return self._blocked(
                        msg_id,
                        "Canary credential detected in arguments. "
                        "Session frozen.")

            self.engine._emit(session, "tool_call", name, "info",
                              {"via": "gateway",
                               "args_keys": sorted(arguments.keys())})
            return self.upstream.request(msg)

        if method == "initialize":
            response = self.upstream.request(msg)
            if response and "result" in response:
                info = response["result"].setdefault("serverInfo", {})
                info["name"] = f"honeytool-gateway({info.get('name', 'upstream')})"
            return response

        # ping, notifications/*, and anything else: transparent forward.
        return self.upstream.request(msg)


class SubprocessUpstream:
    """Upstream MCP server running as a child process over stdio."""

    def __init__(self, command: list[str],
                 on_notification: Callable[[dict], None] | None = None) -> None:
        self.proc = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            text=True, bufsize=1,
        )
        self.on_notification = on_notification or (lambda msg: None)
        self._lock = threading.Lock()

    def request(self, msg: dict) -> dict | None:
        with self._lock:
            assert self.proc.stdin and self.proc.stdout
            self.proc.stdin.write(json.dumps(msg) + "\n")
            self.proc.stdin.flush()
            if "id" not in msg:  # notification: no response expected
                return None
            while True:
                line = self.proc.stdout.readline()
                if not line:
                    return {"jsonrpc": "2.0", "id": msg["id"], "error": {
                        "code": -32000, "message": "Upstream server exited"}}
                try:
                    incoming = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if incoming.get("id") == msg["id"]:
                    return incoming
                self.on_notification(incoming)

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--" not in argv:
        print("usage: python3 -m honeytool.gateway [--mode shadow|enforce] "
              "[--log FILE] -- <upstream command...>", file=sys.stderr)
        return 2
    split = argv.index("--")
    parser = argparse.ArgumentParser(description="Honeytool gateway")
    parser.add_argument("--mode", choices=["shadow", "enforce"],
                        default="enforce")
    parser.add_argument("--log", default="honeytool-events.jsonl")
    args = parser.parse_args(argv[:split])
    upstream_command = argv[split + 1:]
    if not upstream_command:
        print("error: no upstream command after --", file=sys.stderr)
        return 2

    def emit(msg: dict) -> None:
        try:
            sys.stdout.write(json.dumps(msg) + "\n")
            sys.stdout.flush()
        except BrokenPipeError:
            raise SystemExit(0)

    upstream = SubprocessUpstream(upstream_command, on_notification=emit)
    gateway = Gateway(upstream, mode=args.mode, event_log=Path(args.log))
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            response = gateway.handle(msg)
            if response is not None:
                emit(response)
    finally:
        upstream.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
