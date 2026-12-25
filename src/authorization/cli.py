"""The authorization command line: collect, scan, remediate, gate, policy output and services."""

import argparse
import importlib
import json
import sys
from dataclasses import replace
from pathlib import Path

from rich.console import Console
from rich.table import Table

from authorization import (
    central_policy,
    federation,
    gate,
    model,
    remediation,
    report,
    rules,
    terraform,
)

COLOR = {"critical": "bold red", "high": "yellow", "medium": "white"}


def show_findings(console: Console, findings: list[rules.Finding]) -> None:
    """Show the findings as a table."""
    table = Table(show_lines=False, expand=True)
    for column in ("Rule", "Severity", "Entity", "Explanation"):
        table.add_column(column, overflow="fold")
    for b in findings:
        table.add_row(b.rule, f"[{COLOR[b.severity]}]{b.severity}[/]", b.entity, b.explanation)
    console.print(table)


def show_remediation(console: Console, tenant: model.Tenant) -> None:
    """Show the remediation plan per group, with the verification."""
    items, settings = remediation.plan(tenant)
    for p in items:
        console.print(
            f"[bold]Group {p.group}[/] {p.identity} (team {p.team}): {remediation.GROUPS[p.group]}"
        )
        for step in p.steps:
            console.print(f"   - {step}")
    for i in settings:
        console.print(f"[bold]Setting[/] {i.description()}")
    console.print("[bold]Verification[/]")
    for index, step in enumerate(remediation.VERIFICATION, start=1):
        console.print(f"   {index}. {step}")


def _tenant(args: argparse.Namespace) -> model.Tenant:
    """The tenant snapshot; with `--policy` the broker from the policy is known."""
    tenant = model.load(Path(args.directory))
    if getattr(args, "policy", None):
        principal = central_policy.load(Path(args.policy)).broker_principal.lower()
        tenant = replace(tenant, brokers=tenant.brokers | {principal})
    return tenant


def _scan(args: argparse.Namespace) -> int:
    console = Console()
    tenant = _tenant(args)
    findings = rules.check(tenant)
    u = federation.urgency(tenant)
    show_findings(console, findings)
    console.print(f"[bold red]{report.headline(u)}[/]")
    console.print("Coverage behind that figure:")
    for item in report.coverage(tenant, findings):
        console.print(f"- {item}", markup=False, highlight=False)
    if args.report:
        items, settings = remediation.plan(tenant)
        text = report.markdown(tenant, u, findings, items, settings)
        Path(args.report).write_text(text, encoding="utf-8")
    return 2 if args.strict and any(b.severity == "critical" for b in findings) else 0


def _remediate(args: argparse.Namespace) -> int:
    show_remediation(Console(), _tenant(args))
    return 0


def _gate(args: argparse.Namespace) -> int:
    plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    tenant = model.load(Path(args.tenant)) if args.tenant else None
    verdicts = gate.check(central_policy.load(Path(args.policy)), plan, tenant)
    console = Console()
    for u in verdicts:
        color = "red" if u.kind == "refusal" else "yellow"
        console.print(f"[{color}]{u.kind} {u.rule}[/] {u.address}: {u.explanation}")
    refusals = sum(u.kind == "refusal" for u in verdicts)
    console.print(f"{refusals} refusal(s): {'apply blocked' if refusals else 'apply allowed'}")
    return 1 if refusals else 0


def _policy(args: argparse.Namespace) -> int:
    b = central_policy.load(Path(args.policy))
    if args.what == "federations":
        output: object = sorted({f.key for f in b.federations()})
    elif args.what == "conditions":
        output = {m.scope: m.condition for m in b.broker_assignments()}
    else:
        output = terraform.input_data(b)
    print(json.dumps(output, indent=2, ensure_ascii=False))
    return 0


def _cleanup(argv: list[str]) -> int:
    from authorization.broker import cleaner  # noqa: PLC0415
    from authorization.broker.app import azure_from_environment  # noqa: PLC0415

    b = central_policy.load(Path(cleaner.parser().parse_args(argv).policy))
    return cleaner.main(argv, azure_from_environment(b))


def _collect(args: argparse.Namespace) -> int:
    from authorization import collect  # noqa: PLC0415

    snapshot = collect.collect(args.organization, args.production, args.test, apps=args.apps)
    collect.write(snapshot, Path(args.out))
    return 0


_SERVICES = {
    "broker": "authorization.broker.app",
    "github-emulator": "authorization.emulator.github",
    "azure-emulator": "authorization.emulator.azure",
    "demo": "authorization.demo",
}


def _service(name: str) -> int:
    # Services load FastAPI and uvicorn only when they start; `scan` and `gate` stay fast.
    importlib.import_module(_SERVICES[name]).main()
    return 0


def parser() -> argparse.ArgumentParser:
    """Build the argument parser."""
    p = argparse.ArgumentParser(prog="authorization", description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="rules and headline figure on a tenant snapshot")
    s.add_argument("directory")
    s.add_argument("--report", help="write the urgency report (Markdown) to this path")
    s.add_argument("--strict", action="store_true", help="exit code 2 on a critical finding")
    s.add_argument("--policy", help="policy.yaml; makes the broker in it known")
    s.set_defaults(function=_scan)
    h = sub.add_parser("remediate", help="remediation plan in groups V, A, B, C and M")
    h.add_argument("directory")
    h.add_argument("--policy", help="policy.yaml; makes the broker in it known")
    h.set_defaults(function=_remediate)
    o = sub.add_parser("gate", help="check terraform show -json against the policy")
    o.add_argument("policy")
    o.add_argument("plan")
    o.add_argument("--tenant", help="directory with tenant.yaml: recognizes existing principals")
    o.set_defaults(function=_gate)
    b = sub.add_parser("policy", help="federations, ABAC conditions or Terraform input as JSON")
    b.add_argument("what", choices=["federations", "conditions", "terraform"])
    b.add_argument("policy")
    b.set_defaults(function=_policy)
    sub.add_parser("cleanup", help="remove expired leases (see --help)", add_help=False)
    v = sub.add_parser("collect", help="collect a tenant snapshot from Azure (az) and GitHub (gh)")
    v.add_argument("--organization", required=True)
    v.add_argument("--production", action="append", default=[], help="production scope")
    v.add_argument("--test", action="append", default=[], help="test scope")
    v.add_argument("--out", required=True)
    v.add_argument(
        "--apps",
        action="store_true",
        help="also read app registrations, service principals and agent identities (Graph)",
    )
    v.set_defaults(function=_collect)
    for name in _SERVICES:
        sub.add_parser(name).set_defaults(function=lambda _, n=name: _service(n))
    return p


def main(argv: list[str] | None = None) -> None:
    """Entry point of `authorization`."""
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["cleanup"]:
        sys.exit(_cleanup(argv[1:]))
    args = parser().parse_args(argv)
    sys.exit(args.function(args))
