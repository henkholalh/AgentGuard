"""PEP5: the data gateway.

Read path (records returned by data tools):
  * dataset clearance, per-run and per-read row limits (bulk-extraction guard)
  * row filtering: other tenants' rows and rows above the reader's clearance
  * field filtering: undeclared fields dropped by default; fields above the
    reader's clearance dropped, masked, or replaced by a keyed pseudonym
    (stable, so joins still work, but irreversible without the key)

Write path (memory / RAG stores, against poisoning):
  * kill switch, Cedar `write_memory`, provenance required and matched
    against the store's allowed sources, classification not above the store
  * size, per-run write limit, hidden Unicode, secrets, PII
  * injection text blocked or sent to verified human review
  * accepted documents get HMAC-signed provenance metadata

Retrieval path:
  * Cedar `read_memory`; chunks must carry valid signed metadata, so text
    inserted around the gateway (straight into the vector DB) is dropped;
    chunks above the reader's clearance or from another tenant are dropped;
    survivors are scanned and returned as untrusted data

Retention: `retention_due` lists documents past their store's retention.
Encryption at rest/in transit is the job of the platform (KMS, TLS) and the
cloud adapters, not of this gateway.
"""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import threading
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ..audit.ledger import AuditLedger
from ..config import DataConfig, DatasetConfig
from ..control_plane.approvals import ApprovalService
from ..control_plane.authorization import CedarAuthorizer
from ..control_plane.killswitch import KillSwitch
from ..control_plane.transaction_limits import extract_field
from ..gateway.detectors import SECRET_KINDS, detect_injection, mask_pii, strip_hidden
from ..models import Classification, Principal, ToolCall, canonical_json, sha256_hex

WRITE, READ = "write_memory", "read_memory"
MEMORY_REVIEW_TOOL = "__memory_write_review__"


# -- results --------------------------------------------------------------------

@dataclass
class FilterReport:
    rows_in: int = 0
    rows_out: int = 0
    dropped: Counter[str] = field(default_factory=Counter)
    fields_dropped: set[str] = field(default_factory=set)
    fields_masked: set[str] = field(default_factory=set)
    fields_hashed: set[str] = field(default_factory=set)
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"rows_in": self.rows_in, "rows_out": self.rows_out, "dropped": dict(self.dropped),
                "fields_dropped": sorted(self.fields_dropped), "fields_masked": sorted(self.fields_masked),
                "fields_hashed": sorted(self.fields_hashed), "truncated": self.truncated}


@dataclass
class ReadResult:
    ok: bool
    records: list[dict[str, Any]]
    reasons: list[str] = field(default_factory=list)
    report: FilterReport = field(default_factory=FilterReport)


@dataclass
class WriteResult:
    decision: str  # allow | review | block
    text: str = ""
    metadata: dict[str, Any] | None = None
    reasons: list[str] = field(default_factory=list)
    findings: dict[str, Any] = field(default_factory=dict)
    approval_id: str | None = None

    @property
    def allowed(self) -> bool:
        return self.decision == "allow"


@dataclass
class RetrievedChunk:
    text: str
    metadata: dict[str, Any]
    findings: dict[str, Any] = field(default_factory=dict)


@dataclass
class RetrieveResult:
    ok: bool
    chunks: list[RetrievedChunk]
    reasons: list[str] = field(default_factory=list)
    dropped: dict[str, int] = field(default_factory=dict)


class DataGateway:
    def __init__(
        self,
        cfg: DataConfig,
        authorizer: CedarAuthorizer,
        approvals: ApprovalService,
        killswitch: KillSwitch,
        ledger: AuditLedger,
        secret: bytes,
        clock: Callable[[], float] = time.time,
        classifiers: list[Callable[[str], list[str]]] | None = None,
    ) -> None:
        if len(secret) < 32:
            raise ValueError("data signing secret must be at least 32 bytes")
        self.cfg = cfg
        self.authorizer = authorizer
        self.approvals = approvals
        self.killswitch = killswitch
        self.ledger = ledger
        self._secret = secret
        self._clock = clock
        self.classifiers = classifiers or []  # model classifiers: may only add findings
        self._lock = threading.Lock()
        self._rows: Counter[tuple[str, str]] = Counter()     # (run, dataset) -> rows returned
        self._writes: Counter[tuple[str, str]] = Counter()   # (run, store) -> writes accepted

    # -- helpers ---------------------------------------------------------------

    def pseudonym(self, value: Any) -> str:
        digest = hmac.new(self._secret, b"pseudonym:" + canonical_json(value).encode(), hashlib.sha256).hexdigest()
        return f"anon_{digest[:16]}"

    def _sign(self, metadata: dict[str, Any]) -> str:
        body = canonical_json({k: v for k, v in metadata.items() if k != "signature"}).encode()
        return hmac.new(self._secret, b"memory:" + body, hashlib.sha256).hexdigest()

    # -- read path -------------------------------------------------------------

    def filter_records(self, principal: Principal, dataset: str, records: Any, *, run_id: str = "") -> ReadResult:
        try:
            result = self._filter(principal, dataset, records, run_id)
        except Exception as exc:  # noqa: BLE001 - fail closed: return nothing
            result = ReadResult(False, [], [f"guard_error:{type(exc).__name__}"])
        self.ledger.append("data.read", principal=principal.id, dataset=dataset, run_id=run_id, ok=result.ok,
                           reasons=result.reasons, report=result.report.to_dict())
        return result

    def _filter(self, principal: Principal, name: str, records: Any, run_id: str) -> ReadResult:
        ds = self.cfg.datasets.get(name)
        if ds is None:
            return ReadResult(False, [], ["unknown_dataset"])
        if not isinstance(records, list) or not all(isinstance(r, dict) for r in records):
            return ReadResult(False, [], ["records_not_a_list_of_objects"])
        if Classification.parse(ds.classification) > principal.clearance:
            return ReadResult(False, [], ["insufficient_clearance"])
        report = FilterReport(rows_in=len(records))
        out: list[dict[str, Any]] = []
        for row in records:
            kept = self._row(principal, ds, row, report)
            if kept is not None:
                out.append(kept)
        if len(out) > ds.max_rows_per_read:
            out, report.truncated = out[: ds.max_rows_per_read], True
        with self._lock:
            used = self._rows[(run_id, name)]
            allowed = max(0, ds.max_rows_per_run - used)
            if len(out) > allowed:
                out, report.truncated = out[:allowed], True
            self._rows[(run_id, name)] += len(out)
        report.rows_out = len(out)
        reasons = ["run_row_budget_exhausted"] if report.truncated and allowed == 0 else []
        return ReadResult(not reasons, out, reasons, report)

    def _row(self, principal: Principal, ds: DatasetConfig, row: dict[str, Any],
             report: FilterReport) -> dict[str, Any] | None:
        if ds.tenant_field:
            if principal.tenant is None or extract_field(row, ds.tenant_field) != principal.tenant:
                report.dropped["other_tenant"] += 1
                return None
        if ds.row_classification_field:
            raw = extract_field(row, ds.row_classification_field)
            try:
                level = Classification.parse(raw)
            except (KeyError, ValueError, TypeError):
                report.dropped["unclassified_row"] += 1  # unknown label: fail closed
                return None
            if level > principal.clearance:
                report.dropped["row_above_clearance"] += 1
                return None
        kept: dict[str, Any] = {}
        for key, value in row.items():
            policy = ds.fields.get(key)
            if policy is None:
                if ds.unknown_fields == "drop" and key != ds.tenant_field:
                    report.fields_dropped.add(key)
                    continue
                kept[key] = value
            elif Classification.parse(policy.classification) > principal.clearance:
                if policy.action == "drop":
                    report.fields_dropped.add(key)
                    continue
                if policy.action == "mask":
                    kept[key] = "[REDACTED]"
                    report.fields_masked.add(key)
                else:
                    kept[key] = self.pseudonym(value)
                    report.fields_hashed.add(key)
            else:
                kept[key] = value
            # free-text PII masking: skipped for fields explicitly classified confidential+ that the
            # reader is cleared for (those values are intentionally shown)
            sensitive = policy is not None and Classification.parse(policy.classification) >= \
                Classification.CONFIDENTIAL
            if ds.mask_pii_in_text and not sensitive and isinstance(kept.get(key), str):
                kept[key], kinds = mask_pii(kept[key])
                if kinds:
                    report.fields_masked.add(key)
        return kept

    def apply_to_result(self, principal: Principal, dataset: str, raw: Any, records_path: str,
                        run_id: str = "") -> tuple[ReadResult, Any]:
        """Filter the records inside a tool result. Handles MCP results (structuredContent; the text
        copy is rebuilt from the filtered data so it cannot leak the original) and plain dict/list
        results. A result without locatable records is withheld (fail closed)."""
        import copy
        import json

        mcp = isinstance(raw, dict) and ("content" in raw or "structuredContent" in raw)
        container = raw.get("structuredContent") if mcp else raw
        if isinstance(container, list) and records_path in ("", "."):
            records = container
        else:
            records = extract_field(container, records_path) if isinstance(container, dict) else None
        if records is None:
            res = ReadResult(False, [], ["records_not_found"])
            self.ledger.append("data.read", principal=principal.id, dataset=dataset, run_id=run_id, ok=False,
                               reasons=res.reasons, report=res.report.to_dict())
            return res, None
        res = self.filter_records(principal, dataset, records, run_id=run_id)
        if not res.ok and not res.records:
            return res, None
        if isinstance(container, list):
            new_container: Any = res.records
        else:
            new_container = copy.deepcopy(container)
            parts = records_path.split(".")
            node = new_container
            for part in parts[:-1]:
                node = node[part]
            node[parts[-1]] = res.records
        meta = {"rows_returned": res.report.rows_out, "rows_withheld": res.report.rows_in - res.report.rows_out}
        if not mcp:
            return res, new_container
        out = {k: v for k, v in raw.items() if k not in ("content", "structuredContent")}
        out["structuredContent"] = new_container
        out["content"] = [{"type": "text", "text": json.dumps({"data_gateway": meta, **(
            new_container if isinstance(new_container, dict) else {"records": new_container})}, default=str)}]
        return res, out

    # -- write path ------------------------------------------------------------

    def check_write(
        self,
        principal: Principal,
        store: str,
        text: str,
        *,
        source: str | None,
        run_id: str = "",
        classification: str = "internal",
        provenance: list[dict[str, Any]] | None = None,
    ) -> WriteResult:
        """Decide whether `text` may be written to `store`. On allow, persist `result.text` together with
        `result.metadata` (signed) in your store; `retrieve` verifies that metadata later."""
        try:
            result = self._write(principal, store, text, source, run_id, classification, provenance)
        except Exception as exc:  # noqa: BLE001 - fail closed
            result = WriteResult("block", reasons=[f"guard_error:{type(exc).__name__}"])
        self.ledger.append("data.memory_write", principal=principal.id, store=store, run_id=run_id, source=source,
                           decision=result.decision, reasons=result.reasons, findings=result.findings,
                           approval_id=result.approval_id,
                           doc_sha256=sha256_hex(text) if isinstance(text, str) else None)
        return result

    def _write(self, principal: Principal, store: str, text: str, source: str | None, run_id: str,
               classification: str, provenance: list[dict[str, Any]] | None) -> WriteResult:
        sc = self.cfg.memory_stores.get(store)
        if sc is None:
            return WriteResult("block", reasons=["unknown_store"])
        if not isinstance(text, str):
            return WriteResult("block", reasons=["invalid_document"])
        if not self.killswitch.check_for(principal.id).ok:
            return WriteResult("block", reasons=["kill_switch_engaged"])
        store_level = Classification.parse(sc.classification)
        authz = self.authorizer.authorize_store(principal, WRITE, store, int(store_level))
        if not authz.ok:
            return WriteResult("block", reasons=[authz.reason or "write_not_authorized"],
                               findings={"policies": authz.details.get("policies", [])})
        if sc.require_provenance and not source:
            return WriteResult("block", reasons=["provenance_required"])
        if source and not any(fnmatch.fnmatchcase(source, pattern) for pattern in sc.allowed_sources):
            return WriteResult("block", reasons=["source_not_allowed"], findings={"source": source})
        try:
            level = Classification.parse(classification)
        except (KeyError, ValueError):
            return WriteResult("block", reasons=["invalid_classification"])
        if level > store_level:
            return WriteResult("block", reasons=["store_classification_too_low"])
        if level > principal.clearance:
            return WriteResult("block", reasons=["writer_clearance_too_low"])
        if len(text) > sc.max_doc_chars:
            return WriteResult("block", reasons=["document_too_large"])

        findings: dict[str, Any] = {}
        clean, hidden = strip_hidden(text)
        if hidden:
            return WriteResult("block", reasons=["hidden_unicode"], findings={"hidden_unicode": True})
        _, kinds = mask_pii(clean)
        secrets = sorted({k for k in kinds if k in SECRET_KINDS})
        pii = sorted({k for k in kinds if k not in SECRET_KINDS})
        if secrets:
            return WriteResult("block", reasons=["secret_in_document"], findings={"secrets": secrets})
        if pii:
            findings["pii"] = pii
            if sc.pii == "block":
                return WriteResult("block", reasons=["pii_in_document"], findings=findings)
            if sc.pii == "mask":
                clean, _ = mask_pii(clean, only=set(pii))
        injection = detect_injection(clean)
        for classifier in self.classifiers:
            try:
                injection += [c for c in classifier(clean) if c not in injection]
            except Exception:  # noqa: BLE001 - a failing classifier flags, it never clears
                injection.append("classifier_error")
        if injection:
            findings["injection"] = injection
            if sc.on_injection == "block":
                return WriteResult("block", reasons=["injection_in_document"], findings=findings)
            review = ToolCall(principal, MEMORY_REVIEW_TOOL, {
                "store": store, "doc_sha256": sha256_hex(clean), "preview": mask_pii(clean[:500])[0],
                "source": source}, run_id)
            approved = self.approvals.consume(review)
            if approved is None:
                req = self.approvals.request(review, sc.review_tier, note="possible memory poisoning")
                return WriteResult("review", reasons=["injection_in_document"], findings=findings,
                                   approval_id=req.id)
            findings["released_by_review"] = {"approval_id": approved.id, "approvers": approved.approvers}

        with self._lock:
            if self._writes[(run_id, store)] >= sc.max_writes_per_run:
                return WriteResult("block", reasons=["run_write_limit"], findings=findings)
            self._writes[(run_id, store)] += 1
        metadata = {
            "v": 1, "store": store, "writer": principal.id, "tenant": principal.tenant, "source": source,
            "classification": level.name.lower(), "doc_sha256": sha256_hex(clean), "run_id": run_id,
            "written_at": self._clock(), "provenance": provenance or [],
        }
        metadata["signature"] = self._sign(metadata)
        return WriteResult("allow", clean, metadata, [], findings)

    # -- retrieval path --------------------------------------------------------

    def retrieve(self, principal: Principal, store: str, chunks: list[dict[str, Any]], *,
                 run_id: str = "") -> RetrieveResult:
        """Verify chunks read back from a store. Each chunk: {"text": ..., "metadata": {...}}."""
        try:
            result = self._retrieve(principal, store, chunks)
        except Exception as exc:  # noqa: BLE001
            result = RetrieveResult(False, [], [f"guard_error:{type(exc).__name__}"])
        self.ledger.append("data.memory_read", principal=principal.id, store=store, run_id=run_id, ok=result.ok,
                           reasons=result.reasons, returned=len(result.chunks), dropped=result.dropped)
        return result

    def _retrieve(self, principal: Principal, store: str, chunks: list[dict[str, Any]]) -> RetrieveResult:
        sc = self.cfg.memory_stores.get(store)
        if sc is None:
            return RetrieveResult(False, [], ["unknown_store"])
        authz = self.authorizer.authorize_store(principal, READ, store,
                                                int(Classification.parse(sc.classification)))
        if not authz.ok:
            return RetrieveResult(False, [], [authz.reason or "read_not_authorized"])
        out: list[RetrievedChunk] = []
        dropped: Counter[str] = Counter()
        for chunk in chunks:
            text, meta = chunk.get("text"), chunk.get("metadata")
            if not isinstance(text, str) or not isinstance(meta, dict):
                dropped["malformed"] += 1
                continue
            sig = meta.get("signature")
            if not isinstance(sig, str) or not hmac.compare_digest(sig, self._sign(meta)):
                dropped["unsigned_or_tampered"] += 1
                continue
            if meta.get("store") != store or meta.get("doc_sha256") != sha256_hex(text):
                dropped["unsigned_or_tampered"] += 1
                continue
            if meta.get("tenant") != principal.tenant:
                dropped["other_tenant"] += 1
                continue
            if Classification.parse(meta.get("classification", "restricted")) > principal.clearance:
                dropped["above_clearance"] += 1
                continue
            findings: dict[str, Any] = {}
            inj = detect_injection(text)
            if inj:
                findings["injection"] = inj
            out.append(RetrievedChunk(text, meta, findings))
        return RetrieveResult(True, out, [], dict(dropped))

    # -- retention -------------------------------------------------------------

    def retention_due(self, store_or_dataset: str, items: list[dict[str, Any]], *,
                      timestamp_field: str = "written_at") -> list[dict[str, Any]]:
        """Items (metadata dicts) older than the configured retention. Delete them, then call
        `record_deletion` so the deletion is on the audit trail."""
        cfg = self.cfg.memory_stores.get(store_or_dataset) or self.cfg.datasets.get(store_or_dataset)
        days = getattr(cfg, "retention_days", None)
        if not days:
            return []
        cutoff = self._clock() - days * 86400
        return [m for m in items if isinstance(m.get(timestamp_field), (int, float)) and m[timestamp_field] < cutoff]

    def record_deletion(self, store_or_dataset: str, ids: list[str], reason: str = "retention") -> None:
        self.ledger.append("data.deleted", target=store_or_dataset, ids=ids, count=len(ids), reason=reason)
