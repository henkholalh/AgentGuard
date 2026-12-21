"""agentguard command line.

  agentguard check     --config guardrails.yaml
  agentguard pin       --config guardrails.yaml            # fingerprint downstream tools into the lock file
  agentguard serve     --config guardrails.yaml --principal it-ops-agent
  agentguard approvals list|approve|reject ...             # human-in-the-loop (identity token required)
  agentguard approval-server --config guardrails.yaml      # OIDC-authenticated API + Slack buttons
  agentguard guard-server    --config guardrails.yaml      # ingress/egress guards over HTTP
  agentguard kill      engage|release|status ...           # corrective control
  agentguard audit     verify --config guardrails.yaml
"""

from __future__ import annotations

import argparse
import json
import sys
import os
import time
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

import anyio

from .audit.ledger import AuditLedger
from .config import GuardrailConfig
from .control_plane.approvals import ApprovalError, ApprovalService
from .control_plane.authorization import CedarAuthorizer
from .control_plane.killswitch import KillSwitch
from .control_plane.tool_registry import load_pins, tool_fingerprint, write_pins
from .identity.models import UNVERIFIED_CLI, IdentityError, VerifiedApprover
from .identity.oidc import OIDCVerifier


def _load(args: argparse.Namespace) -> GuardrailConfig:
    return GuardrailConfig.load(args.config)


def cmd_check(args: argparse.Namespace) -> int:
    cfg = _load(args)
    CedarAuthorizer(cfg.policy_text(), cfg.tools)
    pins = load_pins(cfg.resolve(cfg.lock_path))
    print(f"config ok: policy_version={cfg.policy_version}, {len(cfg.principals)} principals, "
          f"{len(cfg.tools)} tools, {len(cfg.servers)} servers")
    for name, tool in sorted(cfg.tools.items()):
        pinned = "pinned" if tool.server and name in pins.get(tool.server, {}) else (
            "local" if tool.server is None else "UNPINNED")
        print(f"  {name:28} tier {tool.risk_tier}  server={tool.server or '-':10} {pinned}")
    ap = cfg.approvals
    channels = [n for n, on in (("oidc", ap.oidc), ("slack", ap.slack)) if on]
    print(f"approvals: {len(ap.approvers)} approvers, channels: {', '.join(channels) or 'none'}, "
          f"MFA required for tiers {ap.mfa_required_tiers}")
    for name, a in sorted(ap.approvers.items()):
        bound = len(a.emails) + len(a.oidc_subjects) + len(a.slack_user_ids)
        print(f"  {name:28} max tier {a.max_tier}  {bound} identity binding(s)"
              + ("" if bound or ap.allow_unverified_cli else "  WARNING: cannot be verified"))
    if not ap.approvers:
        print("warning: no approvers configured; every tier 2/3 call will wait forever", file=sys.stderr)
    if ap.allow_unverified_cli:
        print("WARNING: allow_unverified_cli is on: anyone with CLI access can approve as anyone (development only)",
              file=sys.stderr)
    if not channels and not ap.allow_unverified_cli and ap.approvers:
        print("warning: no verified approval channel (oidc / slack): approvals are impossible", file=sys.stderr)
    return 0


async def _discover(cfg: GuardrailConfig) -> dict[str, dict[str, str]]:
    from mcp import Client

    from .gateway.mcp_proxy import client_target

    pins: dict[str, dict[str, str]] = {}
    async with AsyncExitStack() as stack:
        for name, server in cfg.servers.items():
            client = await stack.enter_async_context(Client(client_target(server)))
            listed = await client.list_tools()
            pins[name] = {
                t.name: tool_fingerprint(t.name, t.description, t.input_schema)
                for t in listed.tools if t.name in cfg.tools and cfg.tools[t.name].server == name
            }
    return pins


def cmd_pin(args: argparse.Namespace) -> int:
    cfg = _load(args)
    lock = cfg.resolve(cfg.lock_path)
    if lock is None:
        print("set 'lock_path' in the config first", file=sys.stderr)
        return 2
    old = load_pins(lock)
    new = anyio.run(_discover, cfg)
    for server, tools in new.items():
        for tool, fp in tools.items():
            before = old.get(server, {}).get(tool)
            state = "new" if before is None else ("unchanged" if before == fp else "CHANGED")
            print(f"  {server}/{tool}: {state}")
    if not args.yes:
        print("review the list above, then re-run with --yes to write the lock file")
        return 1
    write_pins(lock, new)
    print(f"wrote {lock}")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    from .framework import Guardrails
    from .gateway.mcp_proxy import MCPGateway, client_target

    g = Guardrails.from_config(args.config)
    principal = g.config.principal(args.principal)
    downstream = {name: client_target(s) for name, s in g.config.servers.items()}

    async def main() -> None:
        async with MCPGateway(g.gateway, principal, downstream) as proxy:
            await proxy.serve_stdio()

    anyio.run(main)
    return 0


def cmd_gateway_server(args: argparse.Namespace) -> int:
    """The Tool/MCP gateway as a shared network service with per-agent token authentication."""
    import uvicorn

    from .framework import Guardrails
    from .gateway.mcp_proxy import client_target
    from .gateway.remote import RemoteMCPGateway, build_remote_app
    from .identity.agent_tokens import AgentTokenVerifier

    g = Guardrails.from_config(args.config)
    rg = g.config.remote_gateway
    if rg is None:
        raise SystemExit("remote_gateway is not configured")
    downstream = {name: client_target(s) for name, s in g.config.servers.items()}
    proxy = RemoteMCPGateway(g.gateway, downstream, AgentTokenVerifier(rg))
    app = build_remote_app(proxy, path=rg.path, allowed_hosts=rg.allowed_hosts or None)
    host = args.host or rg.host
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("agentguard: serving beyond localhost; terminate TLS in front of this server", file=sys.stderr)
    uvicorn.run(app, host=host, port=args.port or rg.port, log_level="warning")
    return 0


def _approvals(args: argparse.Namespace) -> tuple[GuardrailConfig, ApprovalService]:
    from .cloud.runtime import open_runtime

    cfg = _load(args)
    rt = open_runtime(cfg)
    return cfg, ApprovalService(rt.store, cfg.approvals, ledger=rt.ledger)


def _approver(cfg: GuardrailConfig, args: argparse.Namespace) -> VerifiedApprover:
    """An identity token from the IdP, or (development only) an unverified name."""
    token = args.token
    if args.token_file:
        token = Path(args.token_file).read_text(encoding="utf-8").strip()
    token = token or os.environ.get("AGENTGUARD_ID_TOKEN")
    if token:
        if cfg.approvals.oidc is None:
            raise IdentityError("OIDC is not configured (approvals.oidc)")
        return OIDCVerifier(cfg.approvals.oidc, cfg.approvals.approvers).verify(token)
    if args.approver:
        if not cfg.approvals.allow_unverified_cli:
            raise IdentityError("--as is disabled: pass an identity token (--token, --token-file or "
                                "AGENTGUARD_ID_TOKEN). Development configs may set approvals.allow_unverified_cli.")
        print("warning: unverified approver identity (development mode)", file=sys.stderr)
        return VerifiedApprover(args.approver, UNVERIFIED_CLI, f"cli|{args.approver}", mfa=False)
    raise IdentityError("an identity token is required (--token, --token-file or AGENTGUARD_ID_TOKEN)")


def _fmt_request(r: Any) -> str:
    left = max(0, int(r.expires - time.time()))
    return (f"{r.id}  {r.status:9} tier {r.tier}  {r.principal} -> {r.tool} "
            f"{json.dumps(r.arguments, sort_keys=True)}  approvals {len(r.approvers)}/{r.required}"
            f"{'  expires in ' + str(left) + 's' if r.status == 'pending' else ''}")


def cmd_approvals(args: argparse.Namespace) -> int:
    cfg, svc = _approvals(args)
    try:
        if args.action == "list":
            items = svc.list(None if args.all else "pending")
            for r in items:
                print(_fmt_request(r))
            if not items:
                print("no pending approvals" if not args.all else "no approvals")
        elif args.action == "approve":
            who = _approver(cfg, args)
            print(f"approver: {who.identity} via {who.method}{' (MFA)' if who.mfa else ''}")
            print(_fmt_request(svc.approve(args.id, who)))
        elif args.action == "reject":
            who = _approver(cfg, args)
            print(_fmt_request(svc.reject(args.id, who, args.note)))
    except IdentityError as exc:
        print(f"identity not verified: {exc}" + (f" ({exc.detail})" if exc.detail != str(exc) else ""),
              file=sys.stderr)
        return 1
    except ApprovalError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


def cmd_guard_server(args: argparse.Namespace) -> int:
    import uvicorn

    from .framework import Guardrails
    from .guard_server import GuardAPI

    from .cloud.runtime import open_runtime

    cfg = _load(args)
    runtime = open_runtime(cfg)
    token = runtime.secret("AGENTGUARD_SERVICE_TOKEN")
    if not token:
        print(f"set AGENTGUARD_SERVICE_TOKEN (32+ characters) in the {runtime.secrets.name} secret provider "
              "for callers to authenticate", file=sys.stderr)
        return 2
    api = GuardAPI(Guardrails.from_config(cfg, runtime=runtime), token)
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("warning: serve this behind TLS (reverse proxy / API gateway)", file=sys.stderr)
    uvicorn.run(api.app(), host=args.host, port=args.port, log_level="info", server_header=False)
    return 0


def cmd_approval_server(args: argparse.Namespace) -> int:
    import uvicorn

    from .approval_server import build_approval_api

    api = build_approval_api(_load(args))
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("warning: serve this behind TLS (reverse proxy / API gateway)", file=sys.stderr)
    uvicorn.run(api.app(), host=args.host, port=args.port, log_level="info", server_header=False)
    return 0


def cmd_kill(args: argparse.Namespace) -> int:
    from .cloud.runtime import open_runtime

    cfg = _load(args)
    rt = open_runtime(cfg)
    actor = os.environ.get("USER") or os.environ.get("USERNAME") or "cli"
    ks = KillSwitch(rt.store, ledger=rt.ledger)
    if args.action == "engage":
        ks.engage(args.scope, args.target or "*", args.reason, actor=f"cli:{actor}")
        print(f"kill switch engaged: {args.scope} {args.target or '*'}")
    elif args.action == "release":
        print("released" if ks.release(args.scope, args.target or "*", actor=f"cli:{actor}") else "was not engaged")
    else:
        rows = ks.status()
        for r in rows:
            print(f"{r['scope']:9} {r['target']:20} since {time.ctime(r['engaged_at'])}  {r['reason'] or ''}")
        if not rows:
            print("kill switch not engaged")
    return 0


def cmd_keys(args: argparse.Namespace) -> int:
    from .bus.keys import generate_keypair

    private, public = generate_keypair()
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(private + "\n")
        print(f"private key written to {out} (mode 600); keep it with the agent only")
    else:
        print(f"private key (store in the agent's secret store, never in config): {private}")
    print(f"public key (put in principals.{args.principal or '<agent>'}.public_key): {public}")
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    import json as _json

    from .eval import evaluate_gate, run_eval, to_junit, to_markdown, write_baseline

    cfg = _load(args)
    classifiers = []
    for spec in args.classifier or []:
        import importlib

        module, _, attr = spec.partition(":")
        if not attr:
            print(f"--classifier must look like package.module:function, got {spec!r}", file=sys.stderr)
            return 2
        classifiers.append(getattr(importlib.import_module(module), attr))
    report = run_eval(cfg, args.cases or [], corpus_suite=not args.no_corpus, classifiers=classifiers or None,
                      config_classifiers=args.with_classifiers)
    baseline = None
    if args.baseline and Path(args.baseline).exists() and not args.write_baseline:
        baseline = _json.loads(Path(args.baseline).read_text(encoding="utf-8"))
    gate = evaluate_gate(report, baseline, tolerance=args.tolerance, min_detection=args.min_detection,
                         max_false_positives=args.max_false_positives)
    md = to_markdown(report, gate)
    if args.report:
        Path(args.report).write_text(md, encoding="utf-8")
    if args.json:
        Path(args.json).write_text(_json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    if args.junit:
        Path(args.junit).write_text(to_junit(report, gate), encoding="utf-8")
    m = report.metrics()
    d, f, i, c = m["detection"]["overall"], m["false_positives"]["overall"], m["invariants"], m["cases"]
    print(f"attacks caught   {d['caught']}/{d['total']} ({(d['rate'] or 0):.1%})")
    u = m["unseen"]["overall"]
    print(f"unseen phrasings {u['caught']}/{u['total']} ({(u['rate'] or 0):.1%})  <- generalisation estimate")
    print(f"false alarms     {f['false_positive']}/{f['total']} ({(f['rate'] or 0):.1%})")
    print(f"invariants       {i['passed']} passed, {i['failed']} failed, {i['skipped']} skipped")
    print(f"policy cases     {c['passed']} passed, {c['failed']} failed")
    for name, st in report.classifier_stats.items():
        print(f"classifier       {name}: {st['calls']} calls, {st['errors']} errors")
    for imp in gate.improvements:
        print(f"improved: {imp}")
    if args.write_baseline:
        if report.failures():
            print("refusing to write a baseline while invariants or cases fail", file=sys.stderr)
            return 1
        write_baseline(report, args.baseline or "eval-baseline.json")
        print(f"baseline written: {args.baseline or 'eval-baseline.json'}")
        return 0
    for reason in gate.reasons:
        print(f"GATE: {reason}", file=sys.stderr)
    print("release gate: PASS" if gate.passed else "release gate: FAIL")
    return 0 if gate.passed else 1


def cmd_policy_diff(args: argparse.Namespace) -> int:
    from .eval import policy_diff
    from .eval.runner import load_cases

    old = _load(args)
    new = GuardrailConfig.load(args.against)
    _, examples = load_cases(args.cases or [])
    changes = policy_diff(old, new, examples)
    print(f"policy {old.policy_version} -> {new.policy_version}: {len(changes)} decision(s) change")
    for ch in changes:
        b, a = ch["before"] or {}, ch["after"] or {}
        print(f"  {ch['pair']:40} {b.get('effect', '-'):17} -> {a.get('effect', '-'):17} "
              f"tier {b.get('tier', '-')} -> {a.get('tier', '-')}  {', '.join(a.get('reasons', []))}")
    return 1 if changes and args.fail_on_change else 0


def cmd_monitor(args: argparse.Namespace) -> int:
    from .cloud.runtime import open_runtime
    from .observability.alerts import AlertEngine, default_rules, follow

    cfg = _load(args)
    rt = open_runtime(cfg)
    obs = cfg.observability
    rules = (default_rules() if obs.default_alert_rules else []) + list(obs.alert_rules)
    engine = AlertEngine(rules, obs.alert_channels, ledger=rt.ledger, killswitch=KillSwitch(rt.store, ledger=rt.ledger),
                         secrets=rt.secrets)
    where = "database" if rt.ledger.store is not None else str(rt.ledger.path or "memory")
    print(f"monitoring audit ledger ({where}) with {len(rules)} alert rules", file=sys.stderr)
    try:
        follow(rt.ledger, [engine], start_seq=0 if args.from_start else None, poll_seconds=args.poll,
               max_loops=1 if args.once else None)
    except KeyboardInterrupt:
        pass
    engine.flush()
    print(f"alerts fired: {len(engine.fired)}", file=sys.stderr)
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    cfg = _load(args)
    if cfg.audit.backend == "database":
        from .cloud.runtime import open_store
        from .cloud.secrets import open_secrets

        ok, bad = AuditLedger(store=open_store(cfg, open_secrets(cfg.secrets, cfg.base_dir))).verify()
        print("audit ledger intact (database)" if ok else f"AUDIT LEDGER TAMPERED: first bad entry seq={bad}",
              file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    path = cfg.resolve(cfg.audit_path)
    if path is None or not path.exists():
        print("no audit file configured or found", file=sys.stderr)
        return 2
    ok, bad = AuditLedger(path).verify()
    if ok:
        print(f"audit ledger intact: {path}")
        return 0
    print(f"AUDIT LEDGER TAMPERED: first bad entry seq={bad}", file=sys.stderr)
    return 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agentguard", description="Deterministic guardrails for agentic AI")
    sub = p.add_subparsers(dest="command", required=True)

    def with_config(sp: argparse.ArgumentParser) -> argparse.ArgumentParser:
        sp.add_argument("--config", "-c", required=True, help="guardrails YAML")
        return sp

    with_config(sub.add_parser("check", help="validate config and policies")).set_defaults(fn=cmd_check)
    sp = with_config(sub.add_parser("pin", help="fingerprint downstream tools into the lock file"))
    sp.add_argument("--yes", action="store_true", help="write the lock file")
    sp.set_defaults(fn=cmd_pin)
    sp = with_config(sub.add_parser("serve", help="run the MCP gateway on stdio for one principal"))
    sp.add_argument("--principal", required=True)
    sp.set_defaults(fn=cmd_serve)

    sp = with_config(sub.add_parser("approvals", help="human-in-the-loop approvals"))
    asub = sp.add_subparsers(dest="action", required=True)
    al = asub.add_parser("list")
    al.add_argument("--all", action="store_true")
    for name in ("approve", "reject"):
        a = asub.add_parser(name)
        a.add_argument("id")
        a.add_argument("--token", help="OIDC ID/access token from your identity provider")
        a.add_argument("--token-file", help="file containing the token")
        a.add_argument("--as", dest="approver", help="unverified name (only if approvals.allow_unverified_cli)")
        if name == "reject":
            a.add_argument("--note")
    sp.set_defaults(fn=cmd_approvals)

    sp = with_config(sub.add_parser("approval-server", help="authenticated approval API + Slack buttons"))
    sp.add_argument("--host", default="127.0.0.1")
    sp.add_argument("--port", type=int, default=8787)
    sp.set_defaults(fn=cmd_approval_server)

    sp = with_config(sub.add_parser("guard-server", help="ingress (PEP1) and egress (PEP6) guards over HTTP"))
    sp.add_argument("--host", default="127.0.0.1")
    sp.add_argument("--port", type=int, default=8790)
    sp.set_defaults(fn=cmd_guard_server)

    sp = with_config(sub.add_parser("kill", help="kill switch"))
    sp.add_argument("action", choices=["engage", "release", "status"])
    sp.add_argument("--scope", choices=["global", "principal", "tool"], default="global")
    sp.add_argument("--target")
    sp.add_argument("--reason")
    sp.set_defaults(fn=cmd_kill)

    sp = sub.add_parser("keys", help="generate an Ed25519 key pair for an agent or the bus")
    sp.add_argument("action", choices=["generate"])
    sp.add_argument("--principal", help="agent id, for the printed config hint")
    sp.add_argument("--out", help="write the private key to this file (mode 600, must not exist)")
    sp.set_defaults(fn=cmd_keys)

    sp = with_config(sub.add_parser("eval", help="red-team corpus, policy invariants and release gate"))
    sp.add_argument("--cases", action="append", help="YAML file with policy test cases and examples (repeatable)")
    sp.add_argument("--baseline", help="baseline JSON to compare with (or write with --write-baseline)")
    sp.add_argument("--write-baseline", action="store_true", help="record this run as the new baseline")
    sp.add_argument("--tolerance", type=float, default=0.0, help="allowed false-alarm rate increase")
    sp.add_argument("--min-detection", type=float, help="absolute minimum attack detection rate (0-1)")
    sp.add_argument("--max-false-positives", type=float, help="absolute maximum false-alarm rate (0-1)")
    sp.add_argument("--no-corpus", action="store_true", help="skip the red-team corpus (invariants and cases only)")
    sp.add_argument("--classifier", action="append",
                    help="model classifier to evaluate, as package.module:function (text -> list of categories)")
    sp.add_argument("--with-classifiers", action="store_true",
                    help="also run the classifiers configured under `classifiers` (calls those services; costs "
                         "money and sends corpus text to the provider)")
    sp.add_argument("--report", help="write a Markdown report")
    sp.add_argument("--json", help="write a JSON report")
    sp.add_argument("--junit", help="write a JUnit XML report for CI")
    sp.set_defaults(fn=cmd_eval)

    sp = with_config(sub.add_parser("policy-diff", help="preview decision changes between two configurations"))
    sp.add_argument("--against", required=True, help="the new configuration")
    sp.add_argument("--cases", action="append", help="YAML file with `examples` for tool arguments")
    sp.add_argument("--fail-on-change", action="store_true")
    sp.set_defaults(fn=cmd_policy_diff)

    sp = with_config(sub.add_parser("gateway-server", help="run the Tool/MCP gateway as a shared HTTP service"))
    sp.add_argument("--host")
    sp.add_argument("--port", type=int)
    sp.set_defaults(fn=cmd_gateway_server)

    sp = with_config(sub.add_parser("monitor", help="follow the shared audit ledger and evaluate alert rules"))
    sp.add_argument("--from-start", action="store_true", help="replay the whole ledger (default: new events only)")
    sp.add_argument("--once", action="store_true", help="process what is there and exit")
    sp.add_argument("--poll", type=float, default=2.0, help="seconds between polls")
    sp.set_defaults(fn=cmd_monitor)

    sp = with_config(sub.add_parser("audit", help="audit ledger"))
    sp.add_argument("action", choices=["verify"])
    sp.set_defaults(fn=cmd_audit)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.fn(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
