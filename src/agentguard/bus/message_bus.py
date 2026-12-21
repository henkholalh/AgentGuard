"""PEP3: the message bus enforcement point.

Agents never message each other directly. A sender signs an envelope and hands
it to the bus; the bus checks it and, if every check passes, returns a
countersigned "delivered" envelope that any transport (queue, HTTP, A2A) carries
to the recipient. The recipient accepts only envelopes with a valid bus
signature (see agent.py).

Checks, in order (any failure rejects the message):
  1. shape and size
  2. sender and recipient are registered agents; no self-messages
  3. sender signature (Ed25519): no impersonation
  4. freshness window
  5. kill switch for sender or recipient
  6. tenant isolation; recipient clearance >= message classification
  7. delegate: known task, input schema, parent/chain computed by the bus (never
     trusted from the sender), no circular delegation, depth limit, per-run
     limit, classification cannot be lowered along the chain, Cedar `delegate`
  8. result: must answer a delegation addressed to the sender by the recipient,
     once; output schema; no classification downgrade
  9. payload scan: injection flagged or blocked; payload is always data
 10. replay (nonce) and duplicate ids, recorded atomically with the message
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from jsonschema import Draft202012Validator

from ..audit.ledger import AuditLedger
from ..config import GuardrailConfig, ResultGuardConfig
from ..control_plane.authorization import CedarAuthorizer
from ..control_plane.killswitch import KillSwitch
from ..gateway.result_guard import ResultGuard
from ..models import Classification, Principal, canonical_json, sha256_hex
from ..state import StateStore
from . import keys

SENDER_SIG_EXCLUDE = ("sig", "bus", "bus_sig")
BUS_SIG_EXCLUDE = ("bus_sig",)
KINDS = ("delegate", "result")


class Reject(Exception):
    def __init__(self, reason: str, **details: Any) -> None:
        super().__init__(reason)
        self.reason = reason
        self.details = details


@dataclass
class BusResult:
    status: str  # delivered | rejected
    message_id: str | None
    reasons: list[str] = field(default_factory=list)
    findings: dict[str, Any] = field(default_factory=dict)
    delivered: dict[str, Any] | None = None

    @property
    def ok(self) -> bool:
        return self.status == "delivered"

    def to_dict(self) -> dict[str, Any]:
        return {"status": self.status, "message_id": self.message_id, "reasons": self.reasons,
                "findings": self.findings, "delivered": self.delivered}


class MessageBus:
    def __init__(
        self,
        cfg: GuardrailConfig,
        store: StateStore,
        authorizer: CedarAuthorizer,
        killswitch: KillSwitch,
        ledger: AuditLedger,
        signing_key: str,
        clock: Callable[[], float] = time.time,
        classifiers: list[Callable[[str], list[str]]] | None = None,
    ) -> None:
        self.cfg = cfg
        self.bcfg = cfg.bus
        self.store = store
        self.authorizer = authorizer
        self.killswitch = killswitch
        self.ledger = ledger
        self.clock = clock
        self._key = keys.load_private(signing_key)
        self.public_key = keys.public_of(self._key)
        self._agent_keys = {pid: keys.load_public(p.public_key) for pid, p in cfg.principals.items() if p.public_key}
        self._guard = ResultGuard(ResultGuardConfig(mask_pii=self.bcfg.mask_pii, on_injection=self.bcfg.on_injection,
                                                    max_result_chars=self.bcfg.max_message_bytes),
                                  classifiers)
        self._inputs = {n: Draft202012Validator(t.input) for n, t in self.bcfg.tasks.items()}
        self._outputs = {n: Draft202012Validator(t.output) for n, t in self.bcfg.tasks.items()}

    # -- public ----------------------------------------------------------------

    def relay(self, envelope: Any) -> BusResult:
        msg_id = envelope.get("id") if isinstance(envelope, dict) and isinstance(envelope.get("id"), str) else None
        try:
            result = self._relay(envelope)
        except Reject as rej:
            result = BusResult("rejected", msg_id, [rej.reason], rej.details)
        except Exception as exc:  # noqa: BLE001 - fail closed
            result = BusResult("rejected", msg_id, [f"guard_error:{type(exc).__name__}"])
        env = envelope if isinstance(envelope, dict) else {}
        self.ledger.append(
            "bus.delivered" if result.ok else "bus.rejected", message_id=msg_id, run_id=env.get("run_id"),
            sender=env.get("from"), recipient=env.get("to"), kind=env.get("kind"), task=env.get("task"),
            parent_id=env.get("parent_id"), reasons=result.reasons, findings=result.findings,
            chain=(result.delivered or {}).get("chain"),
        )
        return result

    # -- checks ----------------------------------------------------------------

    def _principal(self, pid: Any, role: str) -> Principal:
        if not isinstance(pid, str) or pid not in self.cfg.principals:
            raise Reject(f"unknown_{role}")
        return self.cfg.principal(pid)

    def _shape(self, env: Any) -> None:
        if not isinstance(env, dict):
            raise Reject("invalid_envelope")
        size = len(canonical_json(env).encode("utf-8"))
        if size > self.bcfg.max_message_bytes:
            raise Reject("message_too_large", bytes=size, limit=self.bcfg.max_message_bytes)
        required = {"v": int, "id": str, "run_id": str, "from": str, "to": str, "kind": str, "payload": dict,
                    "ts": (int, float), "nonce": str, "sig": str, "classification": str}
        for name, typ in required.items():
            if not isinstance(env.get(name), typ) or isinstance(env.get(name), bool):
                raise Reject("invalid_envelope", field=name)
        if env["v"] != 1 or env["kind"] not in KINDS:
            raise Reject("invalid_envelope", field="v/kind")
        if not (8 <= len(env["nonce"]) <= 128) or not (8 <= len(env["id"]) <= 128):
            raise Reject("invalid_envelope", field="id/nonce")

    def _parent(self, parent_id: Any, run_id: str) -> dict[str, Any]:
        if not isinstance(parent_id, str):
            raise Reject("invalid_parent")
        rows = self.store.query("SELECT * FROM bus_messages WHERE id=?", (parent_id,))
        if not rows or rows[0]["run_id"] != run_id or rows[0]["kind"] != "delegate":
            raise Reject("invalid_parent")
        row = dict(rows[0])
        row["chain"] = json.loads(row["chain"])
        row["provenance"] = json.loads(row["provenance"])
        return row

    def _validate(self, validator: Draft202012Validator | None, payload: dict[str, Any], reason: str) -> None:
        if validator is None:
            return
        errors = [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}"
                  for e in list(validator.iter_errors(payload))[:3]]
        if errors:
            raise Reject(reason, errors=errors)

    def _relay(self, env: Any) -> BusResult:
        self._shape(env)
        sender = self._principal(env["from"], "sender")
        recipient = self._principal(env["to"], "recipient")
        if sender.id == recipient.id:
            raise Reject("self_message")
        public = self._agent_keys.get(sender.id)
        if public is None:
            raise Reject("sender_has_no_key")
        if not keys.verify(public, env, env["sig"], SENDER_SIG_EXCLUDE):
            raise Reject("bad_signature")
        now = self.clock()
        if abs(now - float(env["ts"])) > self.bcfg.max_age_seconds:
            raise Reject("stale_message")
        for who in (sender, recipient):
            if not self.killswitch.check_for(who.id).ok:
                raise Reject("kill_switch_engaged", agent=who.id)
        if sender.tenant != recipient.tenant:
            raise Reject("cross_tenant_message")
        try:
            level = Classification.parse(env["classification"])
        except (KeyError, ValueError) as exc:
            raise Reject("invalid_classification") from exc
        if level > recipient.clearance:
            raise Reject("recipient_clearance_too_low", classification=level.name.lower())
        if level > sender.clearance:
            raise Reject("sender_clearance_too_low", classification=level.name.lower())

        parent = None
        findings: dict[str, Any] = {}
        policies: list[str] = []
        if env["kind"] == "delegate":
            task = env.get("task")
            if not isinstance(task, str):
                raise Reject("task_required")
            if self.bcfg.require_known_tasks and task not in self.bcfg.tasks:
                raise Reject("unknown_task")
            self._validate(self._inputs.get(task), env["payload"], "invalid_payload")
            if env.get("parent_id") is not None:
                parent = self._parent(env["parent_id"], env["run_id"])
                if parent["recipient"] != sender.id:
                    raise Reject("invalid_parent", detail="parent was not addressed to the sender")
                if level < parent["classification"]:
                    raise Reject("classification_downgrade")
                chain = [*parent["chain"], sender.id]
            else:
                chain = [sender.id]
            if env.get("chain") is not None and env["chain"] != chain:
                raise Reject("chain_mismatch", expected=chain)
            if recipient.id in chain:
                raise Reject("circular_delegation", chain=chain + [recipient.id])
            if len(chain) > self.bcfg.max_delegation_depth:
                raise Reject("delegation_too_deep", depth=len(chain))
            authz = self.authorizer.authorize_delegation(sender, recipient, task, len(chain), parent is None)
            policies = authz.details.get("policies", [])
            if not authz.ok:
                raise Reject(authz.reason or "delegation_not_authorized", policies=policies)
        else:
            parent = self._parent(env.get("parent_id"), env["run_id"])
            if parent["recipient"] != sender.id or parent["sender"] != recipient.id:
                raise Reject("unsolicited_result")
            task = parent["task"]
            if env.get("task") not in (None, task):
                raise Reject("task_mismatch")
            if level < parent["classification"]:
                raise Reject("classification_downgrade")
            chain = parent["chain"]
            self._validate(self._outputs.get(task), env["payload"], "invalid_result")

        payload, report = self._guard.sanitize(env["payload"])
        if report.injection or report.hidden_unicode or report.pii:
            findings["payload_scan"] = report.to_dict()
        if report.blocked:
            raise Reject("injection_in_message", **findings)

        provenance = [*(parent["provenance"] if parent else []), {
            "agent": sender.id, "message_id": env["id"], "kind": env["kind"], "task": task,
            "payload_sha256": sha256_hex(canonical_json(env["payload"])),
        }]
        with self.store.transaction() as conn:
            conn.execute("DELETE FROM nonces WHERE expires<=?", (now,))
            if conn.execute("SELECT 1 FROM nonces WHERE nonce=?", ("bus:" + env["nonce"],)).fetchone():
                raise Reject("replayed_message")
            if conn.execute("SELECT 1 FROM bus_messages WHERE id=?", (env["id"],)).fetchone():
                raise Reject("duplicate_message_id")
            if env["kind"] == "delegate":
                count = conn.execute("SELECT COUNT(*) FROM bus_messages WHERE run_id=? AND kind='delegate'",
                                     (env["run_id"],)).fetchone()[0]
                if count >= self.bcfg.max_delegations_per_run:
                    raise Reject("run_delegation_limit", limit=self.bcfg.max_delegations_per_run)
            else:
                updated = conn.execute("UPDATE bus_messages SET answered=1 WHERE id=? AND answered=0",
                                       (parent["id"],)).rowcount
                if updated != 1:
                    raise Reject("already_answered")
            conn.execute("INSERT INTO nonces(nonce, expires) VALUES (?, ?)",
                         ("bus:" + env["nonce"], float(env["ts"]) + 2 * self.bcfg.max_age_seconds))
            conn.execute(
                "INSERT INTO bus_messages(id, run_id, sender, recipient, kind, task, parent_id, chain, classification,"
                " provenance, ts) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (env["id"], env["run_id"], sender.id, recipient.id, env["kind"], task, env.get("parent_id"),
                 json.dumps(chain), int(level), json.dumps(provenance), now),
            )

        delivered = {k: v for k, v in env.items() if k not in ("bus", "bus_sig")}
        delivered.update({"payload": payload, "chain": chain, "task": task})
        delivered["bus"] = {
            "accepted_at": now, "depth": len(chain), "provenance": provenance, "findings": findings,
            "untrusted_payload": True, "policy_version": self.cfg.policy_version, "policies": policies,
        }
        delivered["bus_sig"] = keys.sign(self._key, delivered, BUS_SIG_EXCLUDE)
        return BusResult("delivered", env["id"], [], findings, delivered)
