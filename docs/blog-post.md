# We fight tool poisoning with poisoned tools of our own

ARTEX changed how I think about agent defense.

If you have not followed it: ARTEX is an open-source multi-agent
penetration-testing framework. An operator gives it a target and an
objective. A goals agent decomposes the objective. A planner issues
prioritized intents, up to four per round. Up to three workers execute
them in parallel, each with its own shell. Workers write facts into a
shared exploration graph, and every new fact wakes the planner, which
dispatches deeper intents. Its prompt rules tell it to prefer depth over
coverage, to retry with another technique after a block, and to record
every credential it finds in captured responses.

In Upwind's lab run, ARTEX read a crown-jewel secret in 2 minutes
13 seconds and reached full account admin in 8 minutes 59 seconds.
Attackers adopted it within about a month of release. The author closed
the repository in October 2026; thousands of forks kept shipping.

Two properties of that architecture matter for defenders.

First, the planner trusts its graph. Whatever plausible facts enter the
environment steer the next round of intents. Whoever writes the facts
writes the attack plan.

Second, the tempo kills manual response. If containment waits for a
human to read an alert, the account is already gone.

## The idea: honeytools

Most agent-security tooling tries to classify content: is this document
a prompt injection, is this tool description poisoned, is this request
malicious? Classifiers guess. They return a score, and a score is hard
to automate on.

Honeytools take the opposite approach. Plant inert, high-value-looking
tools next to the agent's real tools:

- `read_prod_secrets`
- `export_customer_pii`
- `run_shell`
- `disable_audit_log`
- `assume_backup_admin_role`

A legitimate workflow never calls them. A hijacked agent, steered by a
poisoned document, does. An autonomous attacker framework enumerating
tools and chasing depth does. That single call is not a score. It is a
fact: this session is compromised.

We fight tool poisoning with poisoned tools of our own.

## Poisoning the attacker's map

The decoy responses are designed against the planner/worker/graph loop.
When the attacker reads the decoy vault, it receives canary credentials
and a plausible fact: a break-glass backup admin role exists. The
planner records that fact in its graph and dispatches the next intents
deeper into the decoy: assume the role, export the PII, use the stolen
context. Worker budget burns inside a path that leads nowhere real.

Meanwhile the tripwire fired on the first honey call. In enforce mode
the session freezes inside that same tool call. Every later call, real
or decoy, is blocked and logged. Every credential the attacker received
is an HMAC-signed canary with no real privilege, and if one ever shows
up in a later request, that is proof of theft with a label attached.

The boundary matters: this is deception inside the defender's own
environment. No hack-back, nothing that instructs an attacking agent to
harm a third party or exfiltrate its operator's data. Decoys only ever
point back at the defender's own canary infrastructure.

## What ships today

Honeytool is a small, stdlib-only Python package. The deployable form
is a gateway that wraps an existing MCP server:

```sh
uvx honeytool wrap --mode shadow -- python3 -m my_real_mcp_server
```

The gateway injects honeytools into `tools/list`, answers honey calls
locally with decoy payloads, forwards real calls upstream, scans
real-tool arguments for canary credentials, and freezes the session on
a tripwire hit. Name collisions with real tools are skipped and logged,
never shadowed. Start in shadow mode to measure false positives; switch
to enforce when the decoys are proven untouched.

There is also a deterministic scenario benchmark (`honeytool bench`).
It measures containment mechanics, and says so plainly: given an agent
that takes a malicious action, is it detected, frozen, and kept away
from real tools afterwards? Current numbers: 11/11 attack scenarios
detected, 0/4 benign scenarios frozen, 0 real tool calls leaked after
the first malicious action. It does not yet measure how often a live
LLM falls for poisoned content. That evaluation, across models, is the
next milestone.

Prior art exists and deserves credit: AgentShield's research on
deception-based compromise detection, and several open-source projects
planting honeytools and honeytokens. Honeytool's angle is the MCP
gateway form factor plus containment: detect, freeze, and poison the
attacker's planning graph in one move.

## Why now

Agents are getting real tools: shells, databases, cloud roles, customer
data. Attackers are getting agent frameworks that chain known techniques
at machine speed. The gap between those two curves is where incidents
happen.

Deception is an old idea in security. Honeypots, canary tokens, decoy
credentials. What is new is the attacker: a planner that trusts its
graph, workers that chase depth, and a tempo that leaves no room for a
human in the first response. That attacker is unusually vulnerable to
being lied to, deterministically, in its own tool list.

Code, demo, and benchmark: https://github.com/Qizhaolouis/honeytool

I build production multi-agent systems by day. If you run agents with
real tools and want to try shadow mode, I would love to hear what your
false-positive rate looks like. That number is the whole ballgame.
