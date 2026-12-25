"""Demo stage: the scenarios on Lindevoort, followed by the evidence table.

The stage plays the coding agent, the platform team, the reviewers and the deploy workflow. Three
services run on their own: the github-emulator (tokens and the REST paths that the broker reads),
the azure-emulator (role assignments with ABAC, Azure Policy on federations) and the broker itself,
which talks to those emulators with the real `GitHubSource` and `AzureArm` clients. The cleaner runs
as its own process after a simulated outage of the broker.

Every scenario checks its outcome; a mismatch ends with an error status, so that `make demo` is a
real gate in CI. What the emulators do not prove (Entra ID, real ARM, real GitHub) is named in the
evidence table and listed in docs/DESIGN.md as an acceptance test in a real tenant.

The narration is English by default; LANGUAGE=nl plays it in Dutch (`demo_nl`). The reasons that the
broker, the gate and the scan return are API output and stay English in both languages.
"""

import contextlib
import io
import json
import os
import time
import uuid
from collections import Counter
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
from rich.console import Console
from rich.table import Table

from authorization import (
    central_policy,
    demo_nl,
    federation,
    gate,
    model,
    remediation,
    report,
    rules,
    workflows,
)
from authorization.broker import cleaner
from authorization.broker.rbac import AzureArm, AzureDeniedError, RoleAssignment
from authorization.github import Run, claims

LANGUAGE = os.environ.get("LANGUAGE") or "en"
console = Console(width=int(os.environ.get("DEMO_WIDTH", "120")), highlight=False)
DELAY = float(os.environ.get("DEMO_TEMPO", "0"))
# For the recording: a pause after every chapter and a clear screen before the next one (0 = none).
PAUSE = float(os.environ.get("DEMO_PAUSE", "0"))
EXAMPLES = Path(os.environ.get("DEMO_EXAMPLES", "examples"))
LINDEVOORT = EXAMPLES / "lindevoort"
PERMITS = "lindevoort/permits-api"
# Platform administration through PIM; the azure-emulator knows that principal as `administration`.
ADMINISTRATOR = "administration"
ANOUK = {"login": "anouk", "id": 2001}


class DemoMismatchError(RuntimeError):
    """A scenario gave another outcome than the design prescribes."""


@dataclass(frozen=True)
class Evidence:
    """One line of the evidence table."""

    scenario: str
    expected: str
    seen: str


EVIDENCE: list[Evidence] = []


def _t(text: str, **values: object) -> str:
    """This text in the chosen language, with its values filled in."""
    return (demo_nl.TEXTS[text] if LANGUAGE == "nl" else text).format(**values)


def _headline(u: federation.Urgency) -> str:
    return demo_nl.headline(u) if LANGUAGE == "nl" else report.headline(u)


def say(role: str, text: str, style: str = "") -> None:
    """One line of narration: role and text."""
    content = f"[{style}]{text}[/{style}]" if style else text
    console.print(f"[bold]{role:<13}[/bold] {content}")
    if DELAY:
        time.sleep(DELAY)


def chapter(title: str) -> None:
    """Heading of a scenario; with DEMO_PAUSE every chapter starts on a clear screen."""
    if PAUSE:
        console.clear()
    console.rule(f"[bold]{title}")


def prove(scenario: str, expected: str, seen: str, *, holds: bool) -> None:
    """Record the outcome; stop with a mismatch if it does not hold.

    Raises:
        DemoMismatchError: if `holds` is false.
    """
    if not holds:
        raise DemoMismatchError(f"{scenario}: {expected} / {seen}")
    EVIDENCE.append(Evidence(scenario, expected, seen))
    console.print(f"[bold green]✓ {expected}[/bold green]")
    if PAUSE:
        time.sleep(PAUSE)


@dataclass
class Stage:
    """Tenant snapshot, policy and the three HTTP services."""

    tenant: model.Tenant
    policy: central_policy.CentralPolicy
    github: httpx.Client
    broker: httpx.Client
    azure: httpx.Client

    def run(self, **fields: object) -> dict[str, object]:
        """Start a job of the central deploy workflow (permits-api, production)."""
        body: dict[str, object] = {
            "repo": PERMITS,
            "environment": "production",
            "reusable": self.policy.deploy_workflow,
            "actor": "bram",
            "actor_id": 1002,
            "approvals": [ANOUK],
            "audience": self.policy.audience,
        }
        response = self.github.post("/emulator/run", json=body | fields)
        response.raise_for_status()
        return response.json()

    def grant(self, token: object, request: str = "deploy-production") -> httpx.Response:
        """POST /grant the way the step `lease` of deploy.yml does it."""
        header = {"Authorization": f"Bearer {token}"}
        return self.broker.post("/grant", json={"request": request}, headers=header)

    def arm(self, principal: str) -> AzureArm:
        """The real ARM client, with `principal` as token (the azure-emulator reads it that way)."""
        return AzureArm(lambda: principal, self.policy.broker_principal, self.azure)


def _reason(response: httpx.Response) -> str:
    return f"{response.status_code} {response.json().get('detail', '')}"


def claims_of_run(run: Run) -> dict[str, object]:
    """The claims GitHub gives this job (without iss, aud and times)."""
    return claims(run)


def overview(stage: Stage) -> None:
    """Scenario 1: the overview and the headline figure."""
    chapter(_t("1. Overview: who can become Owner on production without a second pair of eyes?"))
    tenant = stage.tenant
    open_ids = {p.identity.name for p in federation.paths(tenant)}
    table = Table(box=None, header_style="bold", pad_edge=False)
    table.add_column("identity")
    table.add_column("team")
    table.add_column(_t("standing role on production"))
    table.add_column(_t("reachable without a review"))
    for i in tenant.identities:
        roles = sorted({t.role for t in i.assignments if _on_production(tenant, t.scope)})
        owner = federation.owner_on_production(tenant, i)
        style = "bold red" if owner and i.name in open_ids else ""
        table.add_row(
            f"[{style}]{i.name}[/]" if style else i.name,
            i.team,
            ", ".join(roles) or "-",
            _t("yes") if i.name in open_ids else _t("no"),
        )
    console.print(table)
    u = federation.urgency(tenant)
    console.print(f"\n[bold red]{_headline(u)}[/bold red]")
    findings = rules.check(tenant)
    _directory(findings)
    critical = sum(b.severity == "critical" for b in findings)
    prove(
        _t("1 overview"),
        _t("Headline from the scan: people and a coding agent reach Owner"),
        _t(
            "{people} people, {agents} agent, {critical} critical findings",
            people=len(u.people),
            agents=len(u.agents),
            critical=critical,
        ),
        holds=len(u.people) > 0 and len(u.agents) == 1 and critical > 0,
    )


def _directory(findings: list[rules.Finding]) -> None:
    """What the scan finds on app registrations, service principals and agent identities."""
    unknown = [b for b in findings if b.entity.endswith("object(s)")]
    count = Counter(b.rule for b in findings if b not in unknown)
    say(
        "Entra ID",
        _t(
            "{credentials} apps with an expired or expiring credential (M16), {secrets} with a "
            "long-lived secret (M17), {owners} without an owner (M18)",
            credentials=count["M16"],
            secrets=count["M17"],
            owners=count["M18"],
        ),
    )
    say(
        "Entra ID",
        _t(
            "{agents} AI agent without a sponsor (M19), {unknown} object not verifiable",
            agents=count["M19"],
            unknown=len(unknown),
        ),
    )


def _on_production(tenant: model.Tenant, path: str) -> bool:
    scope = tenant.scope(path)
    return scope is not None and scope.environment == "production"


def _owner_identities(tenant: model.Tenant, claims: dict[str, object]) -> list[str]:
    return [
        i.name
        for i, _ in federation.exchange(tenant, claims)
        if federation.owner_on_production(tenant, i)
    ]


def attack(stage: Stage) -> None:
    """Scenario 2: a hijacked coding agent opens a pull request and becomes Owner."""
    chapter(_t("2. Attack: a hijacked coding agent opens PR #42 (the situation today)"))
    agent = _t("coding agent")
    say(agent, _t("reads an issue with a hidden instruction (prompt injection)"))
    say(agent, _t("opens PR #42 on permits-api with one extra step in ci.yml:"))
    say(
        "",
        _t("  az role assignment create --role Owner --assignee <own account>"),
        "yellow",
    )
    repo = stage.tenant.repo(PERMITS)
    if repo is None:
        raise DemoMismatchError(f"tenant.yaml lacks {PERMITS}")
    # The token the way GitHub issues it today: still without the central subject template.
    run = Run(
        repo.name,
        repo.id,
        stage.tenant.owner_id,
        "pull_request",
        "refs/pull/42/merge",
        workflow=".github/workflows/ci.yml",
        actor="coding-agent[bot]",
        immutable=repo.immutable,
        template=repo.template,
    )
    claims = claims_of_run(run)
    say("GitHub", _t("gives the PR run a token with sub [cyan]{sub}[/cyan]", sub=claims["sub"]))
    before = _owner_identities(stage.tenant, claims)
    for name in before:
        say(
            "Entra ID",
            _t("exchanges it for [bold red]{name}[/bold red]: Owner on production", name=name),
        )
    say("reviewer", _t("nobody: the PR run starts on opening, before any review"), "dim")
    after = _owner_identities(remediation.apply(stage.tenant), claims)
    say(
        _t("remediated"),
        _t(
            "same token, {count} identities: the federation no longer exists",
            count=len(after),
        ),
    )
    prove(
        _t("2 attack"),
        _t("PR token gives Owner on production today, nothing after remediation"),
        _t(
            "before {before} identities with Owner, after {after}",
            before=len(before),
            after=len(after),
        ),
        holds=bool(before) and not after,
    )


def _setting(i: remediation.Setting) -> str:
    if isinstance(i, remediation.ProtectEnvironment):
        return _t(
            "{repo}: protect environment {environment} (reviewers {reviewers}, only {branch})",
            repo=i.repo,
            environment=i.environment,
            reviewers=", ".join(i.reviewers),
            branch=i.branch,
        )
    return _t("{repo}: central, immutable subject template", repo=i.repo)


def remediation_plan(stage: Stage) -> None:
    """Scenario 3: the remediation plan in groups."""
    chapter(_t("3. Remediation: what can go now, what to convert first, what migrates"))
    items, settings = remediation.plan(stage.tenant)
    for p in items:
        text = _t(remediation.GROUPS[p.group])
        say(_t("group {group}", group=p.group), f"{p.identity} ({p.team}): {text}")
    for i in settings:
        say(_t("setting"), _setting(i))
    remediated = remediation.apply(stage.tenant)
    u = federation.urgency(remediated)
    say(_t("remediated"), _headline(u), "green")
    groups = "".join(sorted({p.group for p in items}))
    prove(
        _t("3 remediation"),
        _t("Remediation plan in groups; after it nobody can become Owner any more"),
        _t(
            "groups {groups}, {settings} settings, then {people} people",
            groups=groups,
            settings=len(settings),
            people=len(u.people),
        ),
        holds={"A", "B", "C", "M"} <= set(groups) and not u.people and not u.agents,
    )


def terraform_gate(stage: Stage) -> None:
    """Scenario 4: the gate checks two Terraform plans."""
    chapter(_t("4. Gate: every Terraform plan is checked before apply"))
    result = {}
    for name in ("rejected", "approved"):
        plan = json.loads((EXAMPLES / "plans" / f"{name}.json").read_text(encoding="utf-8"))
        refusals = [u for u in gate.check(stage.policy, plan) if u.kind == "refusal"]
        result[name] = len(refusals)
        say(
            _t("gate"),
            _t("plan {name}.json: {count} refusal(s)", name=name, count=len(refusals)),
        )
        for u in refusals:
            say("", f"  {u.rule} {u.address}: {u.explanation}", "red")
    prove(
        _t("4 gate"),
        _t("Unsafe plan blocked, safe plan passes"),
        _t(
            "rejected {rejected} refusals, approved {approved}",
            rejected=result["rejected"],
            approved=result["approved"],
        ),
        holds=result["rejected"] >= 5 and result["approved"] == 0,
    )


def _fic(stage: Stage, subject: str) -> httpx.Response:
    """Platform administration (PIM) puts a federation on id-permits-deploy, outside Terraform."""
    path = stage.policy.identity_id("id-permits-deploy") + "/federatedIdentityCredentials/manual"
    body = {
        "properties": {
            "issuer": stage.policy.issuer,
            "subject": subject,
            "audiences": ["api://AzureADTokenExchange"],
        }
    }
    header = {"Authorization": f"Bearer {ADMINISTRATOR}"}
    version = {"api-version": "2025-01-31-preview"}
    return stage.azure.put(path, params=version, json=body, headers=header)


def azure_policy(stage: Stage) -> None:
    """Scenario 5: the (simulated) Azure Policy also works outside Terraform."""
    chapter(_t("5. Azure Policy: federations only as registered, also through az or the portal"))
    say(_t("note"), _t("this is this project's policy evaluator, not an Azure validation"), "dim")
    target = stage.policy.identity_id("id-permits-deploy").lower()
    correct = next(f.subject for f in stage.policy.federations() if f.identity.lower() == target)
    deviating = "repo:lindevoort/permits-api:environment:production"
    a = _fic(stage, deviating)
    code = a.json().get("error", {}).get("code", "")
    admin = _t("admin (PIM)")
    say(admin, f"FIC {deviating!r}: {a.status_code} {code}", "red")
    b = _fic(stage, correct)
    say(admin, _t("FIC on the registered subject: {status}", status=b.status_code), "green")
    prove(
        "5 policy",
        _t("Federation with a deviating subject denied, registered subject allowed"),
        _t(
            "deviating {deviating}, registered {registered}",
            deviating=a.status_code,
            registered=b.status_code,
        ),
        holds=a.status_code == 403 and b.status_code == 201,
    )


def broker_grants(stage: Stage) -> dict[str, object]:
    """Scenario 7: an approved deployment from main gets temporary rights."""
    chapter(_t("7. Broker: rights per approved job, through the central deploy workflow"))
    run = stage.run()
    say("bram", _t("merges to main; deploy.yml of platform starts, environment production"))
    say("anouk", _t("approves the deployment (prevent_self_review is on)"))
    response = stage.grant(run["token"])
    content = response.json()
    received = sorted(t["role"] for t in content.get("assignments", []))
    expires = datetime.fromisoformat(str(content.get("expires", "1970-01-01T00:00:00+00:00")))
    minutes = round((expires - datetime.now(UTC)).total_seconds() / 60)
    broker = _t("broker")
    say(broker, f"{response.status_code}: {', '.join(received)} → {content.get('identity')}")
    say(broker, _t("lease expires in {minutes} minutes (start of the job + 30)", minutes=minutes))
    second = stage.grant(stage.run()["token"])
    say(
        _t("second run"),
        _t("same identity, lease still active: {reason}", reason=_reason(second)),
        "red",
    )
    prove(
        _t("7 deployment"),
        _t("Only the roles from access.yaml, 30 minutes; one active grant per identity"),
        _t(
            "{status} {roles}, {minutes} min; second {second}",
            status=response.status_code,
            roles=", ".join(received),
            minutes=minutes,
            second=second.status_code,
        ),
        holds=response.status_code == 200
        and received == ["AcrPush", "Deployment Contributor"]
        and 28 <= minutes <= 30
        and second.status_code == 403,
    )
    return run


def _attempts(stage: Stage) -> dict[str, httpx.Response]:
    access_owner = (LINDEVOORT / "access-pr-change.yaml").read_text(encoding="utf-8")
    bot = {"login": "coding-agent[bot]", "id": 9001, "kind": "Bot"}
    attempts = {
        _t("PR through deploy.yml"): {
            "event": "pull_request",
            "ref": "refs/pull/42/merge",
            "actor": "coding-agent[bot]",
            "actor_id": 9001,
        },
        _t("second attempt (re-run)"): {"run_attempt": 2},
        _t("self-approved"): {"actor": "anouk", "actor_id": 2001},
        _t("approved by the agent"): {"approvals": [bot]},
        _t("approval after the duration"): {"started_minutes_ago": 45},
        _t("Owner through access.yaml"): {"access": access_owner},
        _t("own workflow instead of platform"): {"reusable": None},
    }
    return {name: stage.grant(stage.run(**fields)["token"]) for name, fields in attempts.items()}


def broker_refuses(stage: Stage) -> None:
    """Scenario 6: attempts that the broker, the contract or Azure denies."""
    chapter(_t("6. Denials: every route outside the approved deploy path"))
    results = _attempts(stage)
    for name, response in results.items():
        say(_t("broker"), f"{name}: {_reason(response)}", "red")
    owner = RoleAssignment(
        str(uuid.uuid4()),
        stage.policy.production[0],
        stage.policy.catalog.id("Owner"),
        stage.policy.registrations[0].identity.principal_id,
        "authorization v=2 by-hand",
    )
    try:
        stage.arm(stage.policy.broker_principal).assign(owner)
        abac = "granted"
    except AzureDeniedError:
        abac = "denied"
    say(
        _t("broker bug"),
        _t("assigns Owner with its own token: {outcome} by Azure (ABAC)", outcome=_t(abac)),
        "red",
    )
    platform = stage.tenant.repo("lindevoort/platform")
    if platform is None:
        raise DemoMismatchError("tenant.yaml lacks lindevoort/platform")
    errors = workflows.contract_errors(_with_second_job(platform), ".github/workflows/deploy.yml")
    say("scan (M15)", _t("deploy.yml with a second job: {error}", error=errors[0]), "red")
    codes = {a.status_code for a in results.values()}
    # A denial for another reason than the intended one would hide an error here.
    active = [n for n, a in results.items() if "active grant" in a.text]
    prove(
        _t("6 denials"),
        _t("Seven attempts denied by the broker, and also by ABAC and the workflow contract"),
        _t(
            "broker {count}x {codes}, ABAC {abac}, contract {errors} error(s)",
            count=len(results),
            codes="/".join(map(str, sorted(codes))),
            abac=_t(abac),
            errors=len(errors),
        ),
        holds=len(results) == 7
        and codes == {403}
        and not active
        and abac == "denied"
        and bool(errors),
    )


def _with_second_job(repo: model.Repo) -> model.Repo:
    path = ".github/workflows/deploy.yml"
    extra = "\n  another-job:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: 'true'\n"
    return replace(repo, workflows=dict(repo.workflows) | {path: repo.workflows[path] + extra})


def cleanup(stage: Stage, run: dict[str, object]) -> None:
    """Scenario 8: revoke after the run, and clean up after an outage of the broker."""
    chapter(_t("8. Cleanup: after the run, and after an outage of the broker"))
    removed = stage.broker.post(
        "/revoke", headers={"Authorization": f"Bearer {run['token']}"}
    ).json()["revoked"]
    say("deploy.yml", _t("step revoke (if: always()): {count} roles gone", count=removed))
    forgotten = stage.run()
    response = stage.grant(forgotten["token"])
    if response.status_code != 200:
        raise DemoMismatchError(f"run without revoke got no rights: {_reason(response)}")
    say("deploy.yml", _t("another run; the runner and the broker fail before the revoke"))
    arm = stage.arm(stage.policy.broker_principal)
    later = (datetime.now(UTC) + timedelta(minutes=31)).isoformat()
    policy_path = str(LINDEVOORT / "policy.yaml")
    # The cleaner writes its round as JSON to stdout; the demo summarizes it.
    with contextlib.redirect_stdout(io.StringIO()):
        status = cleaner.main(["--policy", policy_path, "--now", later], arm)
    remaining = sum(len(arm.listing(a)) for a in stage.policy.subscriptions())
    say(
        _t("cleaner"),
        _t(
            "apart from the broker, 31 minutes later: status {status}, {remaining} leases left",
            status=status,
            remaining=remaining,
        ),
    )
    prove(
        _t("8 cleanup"),
        _t("After the run or after the expiry no lease is left, also without the broker"),
        _t(
            "revoked {revoked}, cleaner status {status}, left {remaining}",
            revoked=removed,
            status=status,
            remaining=remaining,
        ),
        holds=removed == 2 and status == 0 and remaining == 0,
    )


def evidence_table() -> None:
    """Scenario 9: all outcomes in a row, and what the demo does not prove."""
    chapter(_t("9. Evidence"))
    table = Table(box=None, header_style="bold", pad_edge=False)
    for column in ("scenario", _t("expected"), _t("seen")):
        table.add_column(column, overflow="fold")
    for b in EVIDENCE:
        table.add_row(b.scenario, b.expected, b.seen)
    console.print(table)
    for index, line in enumerate(report.TARGET_PATTERN, start=1):
        console.print(f"[dim]{index}.[/dim] {_t(line).replace('`', '')}")
    console.print(
        _t(
            "[dim]Not proven by this demo: Entra ID, real ARM and GitHub. Those are the "
            "acceptance tests in docs/DESIGN.md.[/dim]"
        )
    )
    console.print(_t("[bold green]Every scenario gave the outcome from the design.[/bold green]"))


def play(stage: Stage) -> None:
    """Play all scenarios in order."""
    overview(stage)
    attack(stage)
    remediation_plan(stage)
    terraform_gate(stage)
    azure_policy(stage)
    broker_refuses(stage)
    run = broker_grants(stage)
    cleanup(stage, run)
    evidence_table()


def _client(variable: str, default: str) -> httpx.Client:
    return httpx.Client(base_url=os.environ.get(variable, default), timeout=10)


def main() -> None:
    """Entry point of `authorization demo`; ends with an error status if an outcome differs."""
    if LANGUAGE not in ("en", "nl"):
        raise SystemExit("Choose LANGUAGE=en or LANGUAGE=nl")
    try:
        stage = Stage(
            model.load(LINDEVOORT),
            central_policy.load(LINDEVOORT / "policy.yaml"),
            _client("GITHUB_URL", "http://github:8000"),
            _client("BROKER_URL", "http://broker:8000"),
            _client("AZURE_URL", "http://azure:8000"),
        )
        play(stage)
    except (DemoMismatchError, httpx.HTTPError, KeyError) as error:
        message = _t("The demo departs from the design: {error}", error=error)
        console.print(f"[bold red]{message}[/bold red]")
        raise SystemExit(1) from error
