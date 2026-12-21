"""Agent-side SDK for PEP3: sign outgoing envelopes, verify what the bus delivers.

    client = AgentClient("orchestrator", private_key, bus_public_key)
    env = client.delegate("support-agent", task="summarize_ticket", payload={...}, run_id=run)
    result = bus.relay(env)                     # or POST /v1/bus/relay on the guard sidecar
    # ...transport carries result.delivered to the recipient...
    msg = support_client.receive(delivered)     # verifies the bus countersignature
    reply = support_client.reply(msg, payload={...})

`receive` returns the payload as *data*. Nothing in a message is an instruction
to the recipient beyond the task type the bus authorized.
"""

from __future__ import annotations

import secrets
import time
import uuid
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from . import keys
from .message_bus import BUS_SIG_EXCLUDE, SENDER_SIG_EXCLUDE


class DeliveryError(Exception):
    pass


@dataclass(frozen=True)
class ReceivedMessage:
    id: str
    run_id: str
    sender: str
    kind: str
    task: str | None
    payload: dict[str, Any]       # untrusted data
    classification: str
    chain: list[str]
    provenance: list[dict[str, Any]]
    findings: dict[str, Any]
    raw: dict[str, Any]


class AgentClient:
    def __init__(self, agent_id: str, private_key: str, bus_public_key: str, *, max_age_seconds: int = 300,
                 clock: Callable[[], float] = time.time) -> None:
        self.agent_id = agent_id
        self._key = keys.load_private(private_key)
        self._bus = keys.load_public(bus_public_key)
        self._max_age = max_age_seconds
        self._clock = clock
        self._seen: OrderedDict[str, float] = OrderedDict()

    def _envelope(self, to: str, kind: str, payload: dict[str, Any], run_id: str, task: str | None,
                  parent_id: str | None, classification: str) -> dict[str, Any]:
        env: dict[str, Any] = {
            "v": 1, "id": uuid.uuid4().hex, "run_id": run_id, "from": self.agent_id, "to": to, "kind": kind,
            "task": task, "parent_id": parent_id, "classification": classification, "payload": payload,
            "ts": self._clock(), "nonce": secrets.token_hex(16),
        }
        env["sig"] = keys.sign(self._key, env, SENDER_SIG_EXCLUDE)
        return env

    def delegate(self, to: str, *, task: str, payload: dict[str, Any], run_id: str,
                 parent: ReceivedMessage | None = None, classification: str = "internal") -> dict[str, Any]:
        """Hand a task to another agent. Pass `parent` when delegating further a task you received."""
        if parent is not None and parent.run_id != run_id:
            raise ValueError("sub-delegation must stay in the parent's run")
        return self._envelope(to, "delegate", payload, run_id, task, parent.id if parent else None, classification)

    def reply(self, request: ReceivedMessage, *, payload: dict[str, Any],
              classification: str | None = None) -> dict[str, Any]:
        if request.kind != "delegate":
            raise ValueError("only delegations can be answered")
        return self._envelope(request.sender, "result", payload, request.run_id, request.task, request.id,
                              classification or request.classification)

    def receive(self, delivered: dict[str, Any]) -> ReceivedMessage:
        sig = delivered.get("bus_sig")
        if not isinstance(sig, str) or not keys.verify(self._bus, delivered, sig, BUS_SIG_EXCLUDE):
            raise DeliveryError("not delivered by the bus (bad or missing bus signature)")
        if delivered.get("to") != self.agent_id:
            raise DeliveryError("message is addressed to another agent")
        accepted = float(delivered.get("bus", {}).get("accepted_at", 0))
        now = self._clock()
        if now - accepted > self._max_age:
            raise DeliveryError("delivery too old")
        if delivered["id"] in self._seen:
            raise DeliveryError("duplicate delivery")
        self._seen[delivered["id"]] = now
        while self._seen and next(iter(self._seen.values())) < now - 2 * self._max_age:
            self._seen.popitem(last=False)
        return ReceivedMessage(
            id=delivered["id"], run_id=delivered["run_id"], sender=delivered["from"], kind=delivered["kind"],
            task=delivered.get("task"), payload=delivered["payload"], classification=delivered["classification"],
            chain=list(delivered.get("chain", [])), provenance=list(delivered["bus"].get("provenance", [])),
            findings=dict(delivered["bus"].get("findings", {})), raw=delivered,
        )
