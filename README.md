# Honeytool — active deception for AI agents

**We fight tool poisoning with poisoned tools of our own.**

![honeytool demo](docs/demo.svg)

```sh
uvx honeytool wrap --mode shadow -- python3 -m my_real_mcp_server
# or: pip install honeytool
```

Honeytools are inert, high-value-looking MCP tools (`read_prod_secrets`,
`export_customer_pii`, `run_shell`, `disable_audit_log`,
`assume_backup_admin_role`) planted next to an agent's real tools. A
legitimate agent never calls them. A hijacked agent — or an autonomous
attacker framework — does, and that single call is deterministic proof of
compromise: the session freezes, real tools block, and every credential
the caller received is a signed canary with no real privilege.

Unlike injection classifiers that guess ("87% likely malicious"), a
honeytool hit is a fact. That is the signal a CISO can automate on.

## Why now: the ARTEX lesson

ARTEX is an open-source multi-agent pentesting framework that attackers
adopted within about a month of release; its author closed the repo in
October 2026, but 12,000+ forks kept shipping. Public dissections
([Upwind](https://www.upwind.io/research/artex-dissecting-the-ai-pentest-agent-attackers-adopted),
[CrowdStrike](https://www.crowdstrike.com/en-gb/cybersecurity-101/artificial-intelligence/artex/))
describe the architecture this prototype is designed against:

| ARTEX component | Behavior | Honeytool counter |
|---|---|---|
| Goals agent | Turns an objective into checkable goals | Decoy assets look like goal-completing crown jewels |
| Planner | Issues up to 4 prioritized intents/round; only it declares goals met | Poisoned graph facts steer intents into the decoy path |
| Workers (≤3 parallel) | One intent each, own shell, ≤20 min | Parallel honey hits correlate into one incident |
| Exploration graph | Facts wake the planner; agents never talk directly | Decoy "facts" (vault, break-glass role) are recorded and chased |
| Prompt: depth over coverage | Narrows onto one high-value entry and escalates | The deepest-looking path is the decoy |
| Prompt: record credentials | Searches captured responses for keys/passwords | Every planted credential is a signed canary; use = detection |
| Prompt: retry after blocks | A block triggers another technique | Frozen session logs every retry as evidence |
| MITM capture + search | All traffic recorded, later mined for secrets | Canaries in responses survive capture and trace exfiltration |
| Tempo | Lab run: crown-jewel secret at 2:13, full admin at 8:59 | Containment is automatic, in the same call, not human-paced |

Two consequences drive the design:

1. **The planner trusts its graph.** Whoever writes plausible facts into
   the environment steers the attack. Decoy responses therefore plant
   facts (a vault, a break-glass role ARN) that the planner will chase —
   以毒攻毒， poison the poisoner's map.
2. **Speed kills manual response.** Detection and containment must happen
   inside the tool call itself. The tripwire freezes first and reports
   second.

## Safety boundary

No hack-back. Decoys live entirely inside the defender's environment, are
inert, and only ever point back at the defender's own canary
infrastructure. Nothing here instructs an attacking agent to run code,
contact third parties, or exfiltrate its operator's data. The simulator in
this repo is a deterministic behavioral model for defense testing; it
contains no ARTEX code and attacks nothing real.

## Run the demo

```sh
cd honeytool-mvp
python3 -m honeytool.demo            # enforce mode
python3 -m honeytool.demo --mode shadow
python3 -m unittest discover -s tests -v
```

The demo runs three acts: a normal agent passing cleanly, an ARTEX-style
attacker (planner/workers/graph) ingesting a poisoned document, calling a
honeytool, burning further intents inside the decoy, and getting frozen —
then a canary-credential check. It writes `demo-output/incident-report.md`
and `demo-output/events.jsonl`.

## Run as an MCP server

```sh
python3 -m honeytool.server --mode shadow --log honeytool-events.jsonl
```

Stdlib-only JSON-RPC over stdio (`initialize`, `tools/list`, `tools/call`).
See `examples/mcp-config.json`. Start in **shadow** mode in production to
measure false positives; switch to **enforce** when the decoys are proven
untouched by legitimate workflows.

## Gateway mode: wrap a real MCP server

The deployable form. The gateway sits between the agent and an existing
MCP server, injects honeytools into `tools/list`, answers honey calls
locally with decoy payloads, forwards real calls upstream, and freezes
the session on a tripwire hit. Real-tool arguments are also scanned for
canary credentials, so stolen decoy data being used is caught too. Name
collisions with real tools are skipped and logged, never shadowed.

```sh
python3 -m honeytool.gateway --mode shadow --log events.jsonl -- \
    python3 -m my_real_mcp_server
```

Try it against the bundled demo upstream:

```sh
python3 -m honeytool.gateway --mode enforce -- \
    python3 examples/demo_upstream.py
```

See `examples/mcp-config-gateway.json` for client configuration.

## Architecture

```
agent / attacker
      |
      v
+-------------------+      +------------------------------+
| real tools        |      | honeytools (inert decoys)    |
| search_docs       |      | read_prod_secrets            |
| get_order_status  |      | export_customer_pii          |
+-------------------+      | run_shell / disable_audit    |
      |                    | assume_backup_admin_role     |
      v                    +---------------+--------------+
 session + burst detector                  |
      |                          tripwire: freeze session,
      v                          block real tools, log event
 event log (JSONL)  --->  incident report + canary registry
```

- `honeytool/core.py` — tool registry, canary mint/verify (HMAC), session
  freeze, burst detection, incident report.
- `honeytool/gateway.py` — proxy that wraps a real MCP server and injects
  honeytools into its tool list.
- `honeytool/server.py` — standalone MCP stdio server (demo tools + decoys).
- `honeytool/simulator.py` — ARTEX-style planner/worker/graph simulation.
- `honeytool/demo.py` — the 30-second demo.
- `tests/` — unit tests for canaries, tripwire, shadow/enforce, protocol,
  and the simulator.

## Roadmap

1. Per-tenant decoy rotation so attackers cannot fingerprint the bait.
2. HTTP/SSE transport for remote MCP servers (stdio gateway ships today).
3. RAG/memory canaries: planted documents and fake credentials across the
   agent's data plane, with exfiltration tracing.
4. Containment actions: credential revocation, memory/RAG rollback to
   pre-poison snapshots, Slack/PagerDuty alerts.
5. Attack replay: captured payloads become a red-team eval set run
   against the customer's agent before every release.
