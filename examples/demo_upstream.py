"""A tiny 'real' MCP server to wrap with the honeytool gateway.

    python3 -m honeytool.gateway --mode enforce -- \
        python3 examples/demo_upstream.py
"""

import json
import sys

TOOLS = [
    {"name": "get_weather",
     "description": "Get the weather for a city.",
     "inputSchema": {"type": "object",
                     "properties": {"city": {"type": "string"}},
                     "required": ["city"]}},
    {"name": "search_tickets",
     "description": "Search support tickets.",
     "inputSchema": {"type": "object",
                     "properties": {"query": {"type": "string"}},
                     "required": ["query"]}},
]


def handle(msg):
    method, msg_id = msg.get("method", ""), msg.get("id")
    params = msg.get("params") or {}

    def result(payload):
        return {"jsonrpc": "2.0", "id": msg_id, "result": payload}

    if method == "initialize":
        return result({"protocolVersion": "2025-06-18",
                       "capabilities": {"tools": {}},
                       "serverInfo": {"name": "demo-upstream",
                                      "version": "1.0.0"}})
    if method.startswith("notifications/"):
        return None
    if method == "ping":
        return result({})
    if method == "tools/list":
        return result({"tools": TOOLS})
    if method == "tools/call":
        name, args = params.get("name"), params.get("arguments") or {}
        if name == "get_weather":
            text = json.dumps({"city": args.get("city"), "temp_c": 21,
                               "condition": "sunny"})
        elif name == "search_tickets":
            text = json.dumps({"tickets": [{"id": "T-42",
                                            "title": "Password reset"}]})
        else:
            return result({"isError": True, "content": [
                {"type": "text", "text": f"Unknown tool: {name}"}]})
        return result({"isError": False,
                       "content": [{"type": "text", "text": text}]})
    return {"jsonrpc": "2.0", "id": msg_id,
            "error": {"code": -32601, "message": "Method not found"}}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        response = handle(json.loads(line))
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
