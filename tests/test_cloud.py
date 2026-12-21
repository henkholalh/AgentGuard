"""Cloud portability: secret providers, PostgreSQL state shared by replicas, database audit chain, sinks."""

from __future__ import annotations

import io
import json
import threading
import time
import uuid
from types import SimpleNamespace

import pytest

from agentguard import Guardrails
from agentguard.audit.ledger import AuditLedger
from agentguard.cloud.runtime import open_runtime
from agentguard.cloud.secrets import (AwsSecretsManager, AzureKeyVault, CachingSecrets, FileSecrets,
                                      GcpSecretManager, SecretError, open_secrets)
from agentguard.cloud.sinks import (AzureMonitorSink, BatchingSink, CloudWatchSink, GcpLoggingSink, StdoutSink)
from agentguard.config import SecretsConfig
from agentguard.models import ToolCall

from conftest import SECRET, approver, make_config

pytestmark = pytest.mark.anyio


# -- PostgreSQL (real server via pgserver) -----------------------------------------

@pytest.fixture(scope="session")
def pg_server(tmp_path_factory):
    pgserver = pytest.importorskip("pgserver")
    pytest.importorskip("psycopg")
    srv = pgserver.get_server(str(tmp_path_factory.mktemp("pg")), cleanup_mode="stop")
    yield srv
    srv.cleanup()


@pytest.fixture
def pg_dsn(pg_server, monkeypatch):
    import psycopg

    name = "t_" + uuid.uuid4().hex[:12]
    with psycopg.connect(pg_server.get_uri(), autocommit=True) as c:
        c.execute(f"CREATE DATABASE {name}")
    from psycopg.conninfo import make_conninfo

    dsn = make_conninfo(pg_server.get_uri(), dbname=name)
    monkeypatch.setenv("AGENTGUARD_STATE_DSN", dsn)
    return dsn


def replica(**overrides):
    cfg = make_config(state={"backend": "postgres"}, audit={"backend": "database"}, **overrides)
    return Guardrails.from_config(cfg, credential_secret=SECRET, approval_channels=[], data_secret=b"d" * 32)


async def echo(call, cred):
    return {"ok": True}


async def test_two_replicas_share_approvals_limits_and_kill_switch(pg_dsn):
    a, b = replica(), replica()
    ops = a.config.principal("ops-agent")
    call = ToolCall(ops, "restart", {"host": "web-1", "env": "dev"}, "run-1")
    pending = await a.gateway.call(call, echo)
    assert pending.status.value == "pending_approval"
    b.approvals.approve(pending.approval_id, approver("alice"))           # approved on the other replica
    assert (await a.gateway.call(call, echo)).status.value == "ok"
    assert (await b.gateway.call(ToolCall(ops, "restart", {"host": "web-1", "env": "dev"}, "run-1"), echo)
            ).status.value == "pending_approval"                           # single-use across replicas

    b.killswitch.engage("principal", "ops-agent", "incident")
    denied = await a.gateway.call(ToolCall(ops, "ticket", {"title": "x"}, "run-2"), echo)
    assert denied.status.value == "denied" and "kill_switch_engaged" in denied.decision.reasons
    a.close(), b.close()


def test_transaction_limits_are_atomic_across_replicas(pg_dsn):
    replicas = [replica() for _ in range(4)]
    pay = replicas[0].config.principal("pay-agent")
    results: list[bool] = []
    lock = threading.Lock()

    def worker(g, i):
        call = ToolCall(pay, "pay", {"amount": 400}, f"run-{i}")
        ok, res = g.limits.reserve(call, g.config.tools["pay"].transaction)
        with lock:
            results.append(ok.ok)

    threads = [threading.Thread(target=worker, args=(replicas[i % 4], i)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 3                  # max_per_day 1500 / 400 => exactly 3, never 4
    for g in replicas:
        g.close()


def test_credential_replay_blocked_across_replicas(pg_dsn):
    a, b = replica(), replica()
    call = ToolCall(a.config.principal("ops-agent"), "ticket", {"title": "x"}, "r")
    token = a.broker.issue(call)
    a.broker.verify(token, "ticket", call.plan_hash())
    with pytest.raises(Exception, match="replay"):
        b.broker.verify(token, "ticket", call.plan_hash())
    a.close(), b.close()


def test_database_audit_chain_from_concurrent_replicas(pg_dsn):
    replicas = [replica() for _ in range(3)]

    def spam(g, n):
        for i in range(n):
            g.ledger.append("test.event", i=i)

    threads = [threading.Thread(target=spam, args=(g, 25)) for g in replicas for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    entries = replicas[0].ledger.entries()
    assert len([e for e in entries if e["event"] == "test.event"]) == 150
    assert replicas[1].ledger.verify() == (True, None)

    # tampering with one stored row is detected
    store = replicas[0].ledger.store
    row = store.query("SELECT entry FROM audit_log WHERE seq=10")[0]
    forged = json.loads(row[0])
    forged["data"]["i"] = 999
    store.execute("UPDATE audit_log SET entry=? WHERE seq=10", (json.dumps(forged),))
    assert replicas[2].ledger.verify() == (False, 10)
    for g in replicas:
        g.close()


def test_bus_replay_blocked_across_replicas(pg_dsn):
    from agentguard.bus import AgentClient, generate_keypair

    keys = {a: generate_keypair() for a in ("orch", "worker")}
    principals = {"orch": {"roles": ["orchestrator"], "public_key": keys["orch"][1]},
                  "worker": {"roles": ["worker"], "public_key": keys["worker"][1]}}
    pol = ('@id("d") permit (principal in Role::"orchestrator", action == Action::"delegate", '
           'resource in Role::"worker");')
    bus_priv, bus_pub = generate_keypair()
    make = lambda: Guardrails.from_config(  # noqa: E731
        make_config(state={"backend": "postgres"}, cedar_policy_text=pol, principals=principals,
                    bus={"tasks": {"t": {}}}),
        credential_secret=SECRET, approval_channels=[], bus_signing_key=bus_priv)
    a, b = make(), make()
    env = AgentClient("orch", keys["orch"][0], bus_pub).delegate("worker", task="t", payload={}, run_id="r")
    assert a.bus.relay(env).ok
    assert b.bus.relay(env).reasons == ["replayed_message"]
    a.close(), b.close()


def test_postgres_without_dsn_fails_closed(monkeypatch):
    monkeypatch.delenv("AGENTGUARD_STATE_DSN", raising=False)
    with pytest.raises(SecretError, match="AGENTGUARD_STATE_DSN"):
        replica()


# -- secret providers ---------------------------------------------------------------

def test_file_provider(tmp_path):
    (tmp_path / "AGENTGUARD_CREDENTIAL_SECRET").write_text("s" * 40 + "\n")
    p = FileSecrets(tmp_path)
    assert p.get("AGENTGUARD_CREDENTIAL_SECRET") == "s" * 40
    assert p.get("MISSING") is None
    with pytest.raises(SecretError):
        p.get("../etc/passwd")


def test_aws_secrets_manager_with_moto(monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3

    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    with moto.mock_aws():
        sm = boto3.client("secretsmanager", region_name="eu-west-1")
        sm.create_secret(Name="prod/agentguard/AGENTGUARD_CREDENTIAL_SECRET", SecretString="c" * 40)
        p = AwsSecretsManager(region="eu-west-1", prefix="prod/agentguard/")
        assert p.get("AGENTGUARD_CREDENTIAL_SECRET") == "c" * 40
        assert p.get("NOPE") is None

        cfg = make_config(secrets={"provider": "aws", "prefix": "prod/agentguard/", "aws": {"region": "eu-west-1"}},
                          state={"backend": "sqlite"}, audit={"backend": "file"})
        with pytest.raises(SecretError, match="data signing secret|bus key|credential"):
            Guardrails.from_config(cfg, approval_channels=[])     # required: missing secrets fail at startup
        for name in ("AGENTGUARD_DATA_SIGNING_SECRET", "AGENTGUARD_BUS_SIGNING_KEY"):
            from agentguard.bus import generate_keypair
            sm.create_secret(Name="prod/agentguard/" + name,
                             SecretString=generate_keypair()[0] if "BUS" in name else "d" * 40)
        g = Guardrails.from_config(cfg, approval_channels=[])
        call = ToolCall(g.config.principal("ops-agent"), "ticket", {"title": "x"}, "r")
        g.broker.verify(g.broker.issue(call), "ticket", call.plan_hash())


def test_aws_error_is_not_treated_as_missing():
    class Denied(Exception):
        response = {"Error": {"Code": "AccessDeniedException"}}

    client = SimpleNamespace(get_secret_value=lambda **kw: (_ for _ in ()).throw(Denied()))
    with pytest.raises(SecretError, match="AccessDenied"):
        AwsSecretsManager(client=client).get("X")


class ResourceNotFoundError(Exception):
    pass


class NotFound(Exception):
    pass


def test_azure_key_vault_naming_and_not_found():
    seen = []

    def get_secret(name):
        seen.append(name)
        if name == "agentguard-AGENTGUARD-CREDENTIAL-SECRET":
            return SimpleNamespace(value="az" * 20)
        raise ResourceNotFoundError()

    p = AzureKeyVault("https://v.vault.azure.net", prefix="agentguard/", client=SimpleNamespace(get_secret=get_secret))
    assert p.get("AGENTGUARD_CREDENTIAL_SECRET") == "az" * 20
    assert p.get("OTHER") is None
    assert seen[0] == "agentguard-AGENTGUARD-CREDENTIAL-SECRET"


def test_gcp_secret_manager_path_and_not_found():
    def access(request):
        if request["name"] == "projects/p1/secrets/AGENTGUARD_CREDENTIAL_SECRET/versions/latest":
            return SimpleNamespace(payload=SimpleNamespace(data=b"g" * 40))
        raise NotFound()

    p = GcpSecretManager("p1", client=SimpleNamespace(access_secret_version=access))
    assert p.get("AGENTGUARD_CREDENTIAL_SECRET") == "g" * 40
    assert p.get("OTHER") is None


def test_cache_ttl_and_env_fallback(monkeypatch):
    calls = {"n": 0}

    class Inner:
        name = "aws"

        def get(self, name):
            calls["n"] += 1
            return None if name == "LOCAL_ONLY" else f"v{calls['n']}"

    now = [0.0]
    c = CachingSecrets(Inner(), ttl=60, fallback_to_env=True, clock=lambda: now[0])
    assert c.get("A") == "v1" and c.get("A") == "v1"
    now[0] = 61
    assert c.get("A") == "v2"                                   # rotation picked up after TTL
    monkeypatch.setenv("LOCAL_ONLY", "from-env")
    assert c.get("LOCAL_ONLY") == "from-env"


def test_secrets_config_validation():
    with pytest.raises(ValueError, match="vault_url"):
        SecretsConfig(provider="azure")
    with pytest.raises(ValueError, match="project"):
        SecretsConfig(provider="gcp")
    assert SecretsConfig(provider="aws").is_required and not SecretsConfig().is_required
    assert open_secrets(SecretsConfig()).name == "env"


# -- audit sinks ----------------------------------------------------------------------

def test_stdout_sink_and_ledger_copy():
    buf = io.StringIO()
    ledger = AuditLedger(sinks=[StdoutSink(buf)])
    ledger.append("tool_call.denied", tool="x")
    line = json.loads(buf.getvalue())
    assert line["event"] == "tool_call.denied" and line["severity"] == "WARNING" and line["hash"]


def test_cloudwatch_sink_with_moto(monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3

    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    with moto.mock_aws():
        logs = boto3.client("logs", region_name="eu-west-1")
        logs.create_log_group(logGroupName="/agentguard/audit")
        sink = CloudWatchSink("/agentguard/audit", "gateway-1", client=logs, batch_size=10, flush_seconds=0.1)
        ledger = AuditLedger(sinks=[sink])
        for i in range(25):
            ledger.append("test.event", i=i)
        sink.flush()
        sink.close()
        events = logs.get_log_events(logGroupName="/agentguard/audit", logStreamName="gateway-1")["events"]
        assert len(events) == 25 and json.loads(events[0]["message"])["event"] == "test.event"


def test_azure_and_gcp_sinks_with_stand_in_clients():
    uploads = []
    az = AzureMonitorSink("https://dce", "dcr-1", "Custom-AgentGuard",
                          client=SimpleNamespace(upload=lambda **kw: uploads.append(kw)), flush_seconds=0.1)
    written = []

    class Batch:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def log_struct(self, entry, severity):
            written.append((entry["event"], severity))

    gcp = GcpLoggingSink("agentguard-audit", client=SimpleNamespace(
        logger=lambda name: SimpleNamespace(batch=lambda: Batch())), flush_seconds=0.1)
    ledger = AuditLedger(sinks=[az, gcp])
    ledger.append("bus.rejected", reason="x")
    ledger.append("tool_call.completed")
    for s in (az, gcp):
        s.flush()
        s.close()
    assert uploads[0]["rule_id"] == "dcr-1" and uploads[0]["logs"][0]["Event"] == "bus.rejected"
    assert written == [("bus.rejected", "WARNING"), ("tool_call.completed", "INFO")]


def test_failing_or_slow_sink_never_blocks_enforcement():
    class Broken(BatchingSink):
        def _send(self, batch):
            time.sleep(0.2)
            raise ConnectionError("logging API down")

    sink = Broken(batch_size=5, flush_seconds=0.05, max_queue=100)
    ledger = AuditLedger(sinks=[sink])
    start = time.monotonic()
    for i in range(300):
        ledger.append("e", i=i)
    assert time.monotonic() - start < 1.0                       # appends never wait on the sink
    assert sink.dropped > 0 and ledger.verify() == (True, None)
    sink.close(timeout=0.1)


# -- runtime ------------------------------------------------------------------------

def test_runtime_defaults_are_local(tmp_path):
    cfg = make_config(state_path=str(tmp_path / "s.db"), audit_path=str(tmp_path / "a.jsonl"),
                      state={"backend": "sqlite"}, audit={"backend": "file"})
    rt = open_runtime(cfg)
    assert rt.store.backend == "sqlite" and rt.ledger.path is not None and rt.secrets.name == "env"
    rt.close()


def test_sqlite_database_audit_backend(tmp_path):
    cfg = make_config(state_path=str(tmp_path / "s.db"), state={"backend": "sqlite"}, audit={"backend": "database"})
    g = Guardrails.from_config(cfg, credential_secret=SECRET, approval_channels=[])
    g.ledger.append("x")
    g2 = Guardrails.from_config(cfg, credential_secret=SECRET, approval_channels=[])
    g2.ledger.append("y")
    events = [e["event"] for e in g.ledger.entries()]
    assert events.count("framework.started") == 2 and events.index("x") < events.index("y")
    assert g2.ledger.verify() == (True, None)
    g.close(), g2.close()


def test_guard_server_reads_service_token_from_secret_provider(tmp_path, monkeypatch):
    """Regression: the CLI used to read the service token from the environment only."""
    import uvicorn
    import yaml

    from agentguard import cli

    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    (secrets_dir / "AGENTGUARD_SERVICE_TOKEN").write_text("f" * 40)
    for n in ("AGENTGUARD_CREDENTIAL_SECRET", "AGENTGUARD_DATA_SIGNING_SECRET"):
        (secrets_dir / n).write_text("z" * 40)
    from agentguard.bus import generate_keypair
    (secrets_dir / "AGENTGUARD_BUS_SIGNING_KEY").write_text(generate_keypair()[0])
    cfg = {"policy_version": "t", "cedar_policy_text": 'permit (principal, action, resource);',
           "require_pins": False, "secrets": {"provider": "file", "directory": str(secrets_dir)}}
    path = tmp_path / "g.yaml"
    path.write_text(yaml.safe_dump(cfg))
    monkeypatch.delenv("AGENTGUARD_SERVICE_TOKEN", raising=False)
    started = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: started.update(kw))
    assert cli.main(["guard-server", "-c", str(path), "--port", "9999"]) == 0
    assert started["port"] == 9999
    (secrets_dir / "AGENTGUARD_SERVICE_TOKEN").unlink()
    assert cli.main(["guard-server", "-c", str(path)]) == 2        # file provider is required: fails closed
