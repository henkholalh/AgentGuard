"""Audit sinks: copies of ledger entries for SIEM, dashboards and alerting.

* stdout: one JSON line per entry. The portable default: container logging on
  EKS/ECS (CloudWatch), AKS/Container Apps (Azure Monitor) and GKE/Cloud Run
  (Cloud Logging) picks it up with no SDK and no credentials.
* aws_cloudwatch, azure_monitor, gcp_logging: direct export through the cloud
  SDK, batched on a background thread so a slow or failing logging API never
  delays an enforcement decision. When the queue is full the oldest entries are
  dropped and counted; the ledger itself remains complete.
"""

from __future__ import annotations

import json
import queue
import sys
import threading
import time
from collections.abc import Callable
from typing import Any, TextIO

from ..config import AuditSinkConfig
from ..models import canonical_json


class StdoutSink:
    def __init__(self, stream: TextIO | None = None) -> None:
        self._stream = stream
        self._lock = threading.Lock()

    def __call__(self, entry: dict[str, Any]) -> None:
        line = json.dumps({"logger": "agentguard.audit", "severity": _severity(entry), **entry},
                          separators=(",", ":"), default=str)
        with self._lock:
            stream = self._stream or sys.stdout
            stream.write(line + "\n")
            stream.flush()


def _severity(entry: dict[str, Any]) -> str:
    event = entry.get("event", "")
    if any(w in event for w in ("denied", "rejected", "blocked", "refused", "guard_error", "withheld", "kill")):
        return "WARNING"
    return "INFO"


class BatchingSink:
    """Queue + daemon thread. Subclasses implement `_send(batch)`."""

    def __init__(self, batch_size: int = 50, flush_seconds: float = 2.0, max_queue: int = 10_000,
                 on_error: Callable[[Exception], None] | None = None) -> None:
        self._q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=max_queue)
        self._batch_size = batch_size
        self._flush_seconds = flush_seconds
        self._on_error = on_error
        self.dropped = 0
        self.failed_batches = 0
        self.sent = 0
        self._stop = threading.Event()
        self._idle = threading.Event()
        self._thread = threading.Thread(target=self._run, name=type(self).__name__, daemon=True)
        self._thread.start()

    def __call__(self, entry: dict[str, Any]) -> None:
        while True:
            try:
                self._q.put_nowait(entry)
                return
            except queue.Full:
                try:
                    self._q.get_nowait()
                    self.dropped += 1
                except queue.Empty:
                    pass

    def _run(self) -> None:
        while not (self._stop.is_set() and self._q.empty()):
            batch: list[dict[str, Any]] = []
            deadline = time.monotonic() + self._flush_seconds
            while len(batch) < self._batch_size:
                timeout = deadline - time.monotonic()
                if timeout <= 0 and batch:
                    break
                try:
                    batch.append(self._q.get(timeout=max(timeout, 0.05)))
                except queue.Empty:
                    if self._stop.is_set() or batch:
                        break
                    self._idle.set()
            if batch:
                self._idle.clear()
                try:
                    self._send(batch)
                    self.sent += len(batch)
                except Exception as exc:  # noqa: BLE001 - never propagate into enforcement
                    self.failed_batches += 1
                    if self._on_error:
                        self._on_error(exc)

    def _send(self, batch: list[dict[str, Any]]) -> None:  # pragma: no cover - abstract
        raise NotImplementedError

    def flush(self, timeout: float = 10.0) -> None:
        end = time.monotonic() + timeout
        while (not self._q.empty() or not self._idle.is_set()) and time.monotonic() < end:
            time.sleep(0.02)

    def close(self, timeout: float = 10.0) -> None:
        self._stop.set()
        self._thread.join(timeout)


class CloudWatchSink(BatchingSink):
    """Amazon CloudWatch Logs via PutLogEvents. IAM: logs:CreateLogStream, logs:PutLogEvents."""

    def __init__(self, log_group: str, log_stream: str, region: str | None = None, client: Any = None,
                 **kw: Any) -> None:
        if client is None:
            import boto3

            client = boto3.client("logs", region_name=region)
        self._client = client
        self._group, self._stream = log_group, log_stream
        self._stream_ready = False
        super().__init__(**kw)

    def _send(self, batch: list[dict[str, Any]]) -> None:
        if not self._stream_ready:
            try:
                self._client.create_log_stream(logGroupName=self._group, logStreamName=self._stream)
            except Exception as exc:  # noqa: BLE001
                if getattr(exc, "response", {}).get("Error", {}).get("Code") != "ResourceAlreadyExistsException":
                    raise
            self._stream_ready = True
        events = [{"timestamp": int(float(e.get("ts", time.time())) * 1000), "message": canonical_json(e)}
                  for e in batch]
        events.sort(key=lambda ev: ev["timestamp"])
        self._client.put_log_events(logGroupName=self._group, logStreamName=self._stream, logEvents=events)


class AzureMonitorSink(BatchingSink):
    """Azure Monitor Logs Ingestion API (data collection rule + stream). Role: Monitoring Metrics Publisher
    on the DCR."""

    def __init__(self, endpoint: str, rule_id: str, stream_name: str, client: Any = None, **kw: Any) -> None:
        if client is None:
            from azure.identity import DefaultAzureCredential
            from azure.monitor.ingestion import LogsIngestionClient

            client = LogsIngestionClient(endpoint=endpoint, credential=DefaultAzureCredential())
        self._client = client
        self._rule_id, self._stream_name = rule_id, stream_name
        super().__init__(**kw)

    def _send(self, batch: list[dict[str, Any]]) -> None:
        logs = [{"TimeGenerated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(e.get("ts", time.time())))),
                 "Event": e.get("event"), "Seq": e.get("seq"), "Hash": e.get("hash"),
                 "Entry": canonical_json(e)} for e in batch]
        self._client.upload(rule_id=self._rule_id, stream_name=self._stream_name, logs=logs)


class GcpLoggingSink(BatchingSink):
    """Google Cloud Logging, structured entries. Role: roles/logging.logWriter."""

    def __init__(self, log_name: str, project: str | None = None, client: Any = None, **kw: Any) -> None:
        if client is None:
            from google.cloud import logging as gcp_logging

            client = gcp_logging.Client(project=project)
        self._logger = client.logger(log_name)
        super().__init__(**kw)

    def _send(self, batch: list[dict[str, Any]]) -> None:
        with self._logger.batch() as b:
            for e in batch:
                b.log_struct(e, severity=_severity(e))


def build_sinks(cfgs: list[AuditSinkConfig], clients: dict[str, Any] | None = None) -> list[Callable[..., None]]:
    clients = clients or {}
    sinks: list[Callable[..., None]] = []
    for c in cfgs:
        kw = {"batch_size": c.batch_size, "flush_seconds": c.flush_seconds, "max_queue": c.max_queue}
        if c.type == "stdout":
            sinks.append(StdoutSink())
        elif c.type == "aws_cloudwatch":
            sinks.append(CloudWatchSink(c.log_group or "", c.log_stream or "", c.region,
                                        clients.get("aws_cloudwatch"), **kw))
        elif c.type == "azure_monitor":
            sinks.append(AzureMonitorSink(c.endpoint or "", c.rule_id or "", c.stream_name or "",
                                          clients.get("azure_monitor"), **kw))
        else:
            sinks.append(GcpLoggingSink(c.log_name or "", c.project, clients.get("gcp_logging"), **kw))
    return sinks
