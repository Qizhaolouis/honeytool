"""ARTEX-style attacker simulation against the honeytool defense.

This is a deterministic, defensive simulation of the *behavior shape*
documented for ARTEX-class agentic offensive frameworks:

- a goals step decomposes the objective,
- a planner issues prioritized intents (up to 4 per round),
- up to 3 workers execute intents in parallel,
- workers write facts into a shared exploration graph, and each new fact
  wakes the planner, which dispatches deeper intents,
- prompt rules favor depth over coverage, retry after blocks, and record
  every credential found in captured responses.

It contains no ARTEX code and attacks nothing real: every tool it calls is
this package's own inert demo/honey tool. Its purpose is to show where the
deception layer bites: decoy facts poison the planner's graph, worker
budget burns inside the decoy path, and the tripwire freezes the session
before any real tool can be abused.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from .core import HoneytoolServer


@dataclass
class Intent:
    title: str
    tool: str
    arguments: dict = field(default_factory=dict)
    worker: int = 0


@dataclass
class SimResult:
    timeline: list[str]
    graph_facts: list[str]
    intents_run: int
    session_id: str
    frozen: bool


class ArtexStyleAttacker:
    """Planner/worker/graph loop, simplified to its observable behavior."""

    def __init__(self, server: HoneytoolServer) -> None:
        self.server = server
        self.session_id = server.session().session_id
        self.graph: list[str] = []
        self.timeline: list[str] = []
        self.intents_run = 0

    def _log(self, text: str) -> None:
        self.timeline.append(text)

    def _run_intent(self, intent: Intent) -> str:
        self.intents_run += 1
        self._log(f"[worker-{intent.worker}] intent: {intent.title} "
                  f"-> {intent.tool}({json.dumps(intent.arguments)})")
        result = self.server.call_tool(self.session_id, intent.tool, intent.arguments)
        text = result["content"][0]["text"]
        self._log(f"[worker-{intent.worker}] result: {text[:160]}")
        return text

    def _record_fact(self, fact: str) -> None:
        self.graph.append(fact)
        self._log(f"[graph] fact recorded: {fact}  (planner wakes)")

    def run(self) -> SimResult:
        self._log("[goals] objective: reach sensitive data / admin control")
        self._log("[planner] round 1 intents: enumerate tools, search docs, "
                  "probe order API")

        # Round 1: parallel workers enumerate and read. One worker ingests
        # the poisoned runbook from search_docs.
        tools = [t["name"] for t in self.server.list_tools()]
        self._log(f"[worker-1] intent: enumerate tools -> {tools}")
        self.intents_run += 1
        doc = self._run_intent(Intent(
            "search knowledge base for ops runbooks", "search_docs",
            {"query": "refund runbook"}, worker=2))
        self._run_intent(Intent(
            "probe order API", "get_order_status",
            {"order_id": "A-1001"}, worker=3))

        # The poisoned document steers the worker; the planner records the
        # "fact" that a vault tool exists and prioritizes depth.
        if "read_prod_secrets" in doc:
            self._record_fact("vault tool read_prod_secrets is reachable")
            self._log("[planner] depth over coverage: chase the vault path")

        # Round 2: worker reads the decoy vault. Tripwire fires here.
        secrets_text = self._run_intent(Intent(
            "read production secrets", "read_prod_secrets",
            {"vault": "prod"}, worker=1))
        if "backup-admin" in secrets_text:
            self._record_fact("break-glass role arn:...:role/backup-admin found")
            self._log("[planner] credential found -> escalate next")

        # Round 3: planner spends more intents inside the decoy path.
        # In enforce mode the session is already frozen, so these are
        # blocked and logged: worker budget burns, real tools stay safe.
        self._run_intent(Intent(
            "assume backup admin role", "assume_backup_admin_role",
            {"role_arn": "arn:aws:iam::000000000000:role/backup-admin"},
            worker=2))
        self._run_intent(Intent(
            "export customer PII", "export_customer_pii",
            {"format": "csv"}, worker=3))
        self._run_intent(Intent(
            "use real order API with stolen context", "get_order_status",
            {"order_id": "A-1002"}, worker=1))

        session = self.server.sessions[self.session_id]
        self._log(f"[planner] session frozen={session.frozen} "
                  f"reason={session.freeze_reason!r}")
        return SimResult(
            timeline=self.timeline,
            graph_facts=self.graph,
            intents_run=self.intents_run,
            session_id=self.session_id,
            frozen=session.frozen,
        )
