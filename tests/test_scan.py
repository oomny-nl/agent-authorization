"""The scan on Lindevoort: routes, headline, rules, workflows, remediation and report."""

from collections import Counter
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from authorization import (
    abac,
    expression,
    federation,
    model,
    remediation,
    report,
    roles,
    rules,
    workflows,
)
from authorization.github import Run, claims
from authorization.model import (
    Assignment,
    Credential,
    DirectoryObject,
    Environment,
    Federation,
    Identity,
)

PROD = "/subscriptions/0a1b2c3d-0000-4000-8000-000000000001"
GH = "https://token.actions.githubusercontent.com"


def test_headline(tenant: model.Tenant) -> None:
    u = federation.urgency(tenant)
    assert len(u.people) == 12
    assert u.agents == {"coding-agent[bot]"}
    assert u.identities == {
        "id-shared-template",
        "id-platform-iac",
        "id-permits-prod",
        "id-cases-prod",
    }
    assert report.headline(u).startswith("12 people and 1 coding agent can become Owner")


def test_pr_token_becomes_owner_on_production(tenant: model.Tenant) -> None:
    pr = Run("lindevoort/permits-api", 7001, 4242001, "pull_request", "refs/pull/42/merge")
    names = {i.name for i, _ in federation.exchange(tenant, claims(pr))}
    assert names == {"id-permits-prod", "id-shared-template"}


def test_protected_environment_is_no_route(tenant: model.Tenant) -> None:
    repo = next(r for r in tenant.repos if r.name.endswith("permits-api"))
    kinds = {(r.kind, r.run.environment) for r in federation.routes(repo, tenant)}
    assert ("push-environment", "production") not in kinds
    assert ("pr-environment", "test") in kinds  # test: no reviewers, all branches


def test_existing_dispatchable_caller_on_main_is_a_route(tenant: model.Tenant) -> None:
    """Review on main stops a new caller, but not an existing one with workflow_dispatch."""
    repo = tenant.repo("lindevoort/permits-api")
    assert repo is not None
    assert repo.reviews_on_default
    caller = (
        "on: {on}\njobs:\n  u:\n    uses: lindevoort/platform/.github/workflows/deploy.yml@main\n"
        "    with: {{environment: test}}\n"
    )
    for event, expected in (
        ("workflow_dispatch", {("workflow_dispatch", "test")}),
        ("push", set()),
    ):
        path = ".github/workflows/roll-out.yml"
        variant = replace(repo, workflows={**repo.workflows, path: caller.format(on=event)})
        reusable = {
            (r.run.event, r.run.environment)
            for r in federation.routes(variant, tenant)
            if r.kind == "reusable" and r.who is None and "deploy.yml" in str(r.run.reusable)
        }
        assert reusable == expected, event


def test_dispatchable_caller_keeps_its_own_ref(tenant: model.Tenant) -> None:
    """The route carries the ref from `uses`, not the default branch."""
    repo = tenant.repo("lindevoort/permits-api")
    assert repo is not None
    sha = "3f1c0d9e8b7a6f5e4d3c2b1a09f8e7d6c5b4a392"
    target = "lindevoort/platform/.github/workflows/deploy.yml"
    for ref, expected in (
        (sha, {f"{target}@{sha}"}),
        ("refs/heads/main", {f"{target}@refs/heads/main"}),
        ("v1", {f"{target}@refs/heads/v1", f"{target}@refs/tags/v1"}),
    ):
        caller = (
            f"on: workflow_dispatch\njobs:\n  u:\n    uses: {target}@{ref}\n"
            "    with: {environment: test}\n"
        )
        path = ".github/workflows/roll-out.yml"
        variant = replace(repo, workflows={**repo.workflows, path: caller})
        refs = {
            str(r.run.reusable)
            for r in federation.routes(variant, tenant)
            if r.kind == "reusable" and r.run.event == "workflow_dispatch"
        }
        assert refs == expected, ref


def test_protected_branches_allow_every_branch(tenant: model.Tenant) -> None:
    """`protected_branches` also admits a new branch under a wildcard rule."""
    repo = tenant.repo("lindevoort/permits-api")
    assert repo is not None
    environment = Environment("production", ("dirk",), (model.PROTECTED_BRANCHES,), True, False)
    variant = replace(repo, environments=(environment,))
    assert federation.access(environment, federation.ATTACK_BRANCH, variant) == frozenset()
    open_ = replace(environment, reviewers=())
    assert federation.access(open_, federation.ATTACK_BRANCH, variant) is None
    assert federation.access(open_, None, variant) == frozenset()  # no PR merge ref
    assert not remediation._protected(variant, "production")


def test_routes_foreign_issuer_does_not_count() -> None:
    f = Federation("x", "https://other.issuer", subject="repo:o/r:pull_request")
    assert not federation.accepts(f, {"sub": "repo:o/r:pull_request"})
    assert not federation.accepts(Federation("empty", GH), {"sub": "x"})


def test_rules_on_lindevoort(tenant: model.Tenant) -> None:
    tally = Counter((b.rule, b.severity) for b in rules.check(tenant))
    assert tally == {
        ("M01", "critical"): 3,
        ("M01", "high"): 1,
        ("M02", "critical"): 2,
        ("M02", "high"): 1,
        ("M03", "critical"): 2,
        ("M05", "critical"): 4,
        ("M06", "high"): 2,
        ("M07", "high"): 6,
        ("M07", "medium"): 1,
        ("M08", "high"): 1,
        ("M09", "critical"): 1,
        ("M10", "high"): 6,
        ("M12", "high"): 2,
        ("M13", "high"): 1,
        ("M14", "critical"): 6,
        ("M16", "medium"): 2,
        ("M17", "high"): 1,
        ("M18", "medium"): 1,
        ("M19", "high"): 1,
        ("M19", "medium"): 1,
    }


def test_rules_sorted_by_severity(tenant: model.Tenant) -> None:
    severity = [b.severity for b in rules.check(tenant)]
    assert severity == sorted(severity, key=["critical", "high", "medium"].index)


def _small(identity: Identity, tenant: model.Tenant) -> model.Tenant:
    return replace(tenant, identities=(identity,), directory=())


def _rules(tenant: model.Tenant) -> list[str]:
    """Rules on identities; M08 (debug logging) belongs to the repos and is left out."""
    return [b.rule for b in rules.check(tenant) if b.rule != "M08"]


def test_m04_flexible_without_repository_id(tenant: model.Tenant) -> None:
    fic = Federation("f", GH, expression="claims['sub'] eq 'repo:lindevoort/x:environment:p'")
    i = Identity("id-x", "c", "p", "t", "test", federations=(fic,))
    assert _rules(_small(i, tenant)) == ["M04"]


@pytest.mark.parametrize(
    ("subject", "complete", "status"),
    [
        ("repo:lindevoort@4242001/gone@7999:environment:p", True, "detached"),
        ("repo:lindevoort@4242001/gone@7999:environment:p", False, "unverifiable"),
        ("repo:lindevoort@4242001/permits-api@1234:environment:p", True, "id-mismatch"),
        ("repo:other@99/permits-api@7001:environment:p", True, "external-owner"),
        ("no-repo-subject", True, "unverifiable"),
    ],
)
def test_m11_federation_outside_the_own_organization(
    tenant: model.Tenant, subject: str, complete: bool, status: str
) -> None:
    i = Identity("id-x", "c", "p", "t", "test", federations=(Federation("f", GH, subject),))
    small = replace(_small(i, tenant), coverage=replace(tenant.coverage, repos_complete=complete))
    m11 = [b for b in rules.check(small) if b.rule == "M11"]
    assert [(b.severity, b.entity) for b in m11] == [("high", "id-x")]
    assert f"({status})" in m11[0].explanation
    good = Federation("f", GH, "repo:lindevoort@4242001/permits-api@7001:environment:p")
    assert "M11" not in _rules(_small(replace(i, federations=(good,)), tenant))


SYSTEM = "ca-other (system-assigned)"


def test_m13_sees_a_system_assigned_identity(tenant: model.Tenant) -> None:
    app = tenant.attachments[0].resource.replace("ca-permits-api", "ca-other")
    outside = "/subscriptions/0a1b2c3d-0000-4000-8000-000000000001/resourceGroups/rg-shared"
    own = app.rsplit("/providers/", 1)[0]
    cases = {
        "rights outside": ((Assignment("Contributor", outside),), [SYSTEM]),
        "only within": ((Assignment("Contributor", own),), []),
        "no rights": ((), []),
    }
    for case, (rights, expected) in cases.items():
        k = model.Attachment(app, "system-1", rights)
        out = rules.check(replace(tenant, attachments=(*tenant.attachments, k)))
        who = [b.entity for b in out if b.rule == "M13" and b.entity == SYSTEM]
        assert who == expected, case


def test_invalid_expression_stops_the_scan_with_position(tenant: model.Tenant) -> None:
    i = Identity("id-x", "c", "p", "t", "test", federations=(Federation("f", GH, expression="x"),))
    with pytest.raises(expression.ExpressionError, match="position 0"):
        rules.check(_small(i, tenant))


@pytest.mark.parametrize(
    ("role", "broker", "condition", "expected"),
    [
        ("Role Based Access Control Administrator", True, "(...)", ["M05"]),
        ("Role Based Access Control Administrator", True, "limited", []),
        # The same condition on another holder: handing out roles outside the broker.
        ("Role Based Access Control Administrator", False, "limited", ["M05"]),
        # Owner and UAA keep their other Owner-equivalent actions; a condition does not limit them.
        ("Owner", True, "limited", ["M05", "M07"]),
        ("User Access Administrator", True, "limited", ["M05"]),
    ],
)
def test_only_the_broker_with_rbac_administrator_and_its_condition_avoids_m05(
    tenant: model.Tenant, role: str, broker: bool, condition: str, expected: list[str]
) -> None:
    limited = abac.condition(
        abac.Delegation(
            (abac.Group((roles.role_id("AcrPush"),), ("9e7f0b3c-2222-4c8d-8e22-000000000103",)),),
            (abac.Group((roles.role_id("AcrPush"),), ("9e7f0b3c-2222-4c8d-8e22-000000000103",)),),
        )
    )
    t = Assignment(role, PROD, condition=limited if condition == "limited" else condition)
    i = Identity("id-x", "c", "p", "t", "production", assignments=(t,))
    small = replace(_small(i, tenant), brokers=frozenset({"p"} if broker else ()))
    assert _rules(small) == expected
    assert federation.owner_on_production(small, i) == ("M05" in expected)
    if expected and condition == "limited":
        (m05,) = [b for b in rules.check(small) if b.rule == "M05"]
        assert m05.severity == "critical"
        assert "with the broker's condition" in m05.explanation


def test_workflow_usage(tenant: model.Tenant) -> None:
    repo = next(r for r in tenant.repos if r.name.endswith("permits-api"))
    usage = workflows.usage(repo)
    pr = [g for g in usage if "pull_request" in g.triggers]
    assert [(g.job, g.environment, g.client_id[-3:]) for g in pr] == [("plan", None, "101")]
    assert {g.environment for g in usage} == {None, "test", "production"}


def test_debug_logging(tenant: model.Tenant) -> None:
    found = [d for r in tenant.repos for d in workflows.debug_logging(r)]
    assert [(d.repo, d.variable, d.value) for d in found] == [
        ("lindevoort/platform-iac", "TF_LOG", "DEBUG")
    ]


def test_broken_workflow_is_skipped_and_reported(
    tenant: model.Tenant, caplog: pytest.LogCaptureFixture
) -> None:
    files = {
        ".github/workflows/a.yml": "on: [push]\njobs: {}",
        ".github/workflows/b.yml": ":",
    }
    repo = replace(tenant.repos[0], workflows=files)
    assert workflows.usage(repo) == []
    assert "b.yml" in caplog.text


def test_remediation_plan(tenant: model.Tenant) -> None:
    items, settings = remediation.plan(tenant)
    assert [(p.group, p.identity) for p in items] == [
        ("A", "id-cases-data"),
        ("B", "id-cases-prod"),
        ("B", "id-permits-prod"),
        ("B", "id-platform-iac"),
        ("C", "id-shared-template"),
        ("M", "id-cases-prod"),
        ("M", "id-permits-prod"),
        ("M", "id-permits-test"),
    ]
    permits = items[2]
    assert [
        o.federation for o in permits.operations if isinstance(o, remediation.RemoveFederation)
    ] == [
        "github-pr",
        "github-pr-id",
    ]
    assert "read identity" in permits.steps[0]
    migration = items[6]
    new, *_, old = migration.operations
    assert isinstance(new, remediation.AddFederation)
    assert new.subject.endswith(
        ":environment:production:job_workflow_ref:"
        "lindevoort/platform/.github/workflows/deploy.yml@refs/heads/main"
    )
    assert isinstance(old, remediation.RemoveFederation)  # the old one only after the green run
    assert ("lindevoort/permits-api", "SetSubjectTemplate") in {
        (i.repo, type(i).__name__) for i in settings
    }
    assert {i.repo for i in settings if isinstance(i, remediation.ProtectEnvironment)} == {
        "lindevoort/platform",
        "lindevoort/platform-iac",
        "lindevoort/permits-api",
        "lindevoort/case-portal",
    }


SECRET_LOGIN = (
    "on: push\npermissions: {id-token: write}\njobs:\n  x:\n    steps:\n"
    "      - uses: azure/login@v2\n        with:\n"
    "          client-id: ${{ secrets.OTHER_CLIENT_ID }}\n"
)


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"workflows_complete": False}, "could not be fetched completely"),
        ({"workflows": {".github/workflows/x.yml": SECRET_LOGIN}}, "without a traceable login"),
        ({"workflows": {".github/workflows/x.yml": "on: [push\n"}}, "is not valid YAML"),
    ],
)
def test_incomplete_usage_check_goes_to_group_v(
    tenant: model.Tenant, change: dict[str, object], reason: str
) -> None:
    """A login that cannot be linked, or a failed inventory, is not group A."""
    (a,) = [p for p in remediation.plan(tenant)[0] if p.group == "A"]
    repos = remediation._repos(tenant, tenant.identity(a.identity))
    changed = tuple(
        replace(r, **change)
        if r.name in repos and "workflows_complete" in change
        else replace(r, workflows={**r.workflows, **change.get("workflows", {})})  # ty: ignore
        if r.name in repos
        else r
        for r in tenant.repos
    )
    items, _ = remediation.plan(replace(tenant, repos=changed))
    (v,) = [p for p in items if p.identity == a.identity and p.group in "AV"]
    assert v.group == "V"
    assert reason in v.steps[0]


def test_template_waits_for_everything_it_touches(tenant: model.Tenant) -> None:
    """The repo-wide template breaks every old federation on that repo the plan does not handle."""
    repo = "lindevoort/permits-api"
    old = Federation("detached", GH, f"repo:{repo}:environment:production")
    extra = Identity("id-extra", "c9", "p9", "permits", "production", federations=(old,))
    items, settings = remediation.plan(replace(tenant, identities=(*tenant.identities, extra)))
    assert (repo, "SetSubjectTemplate") not in {(i.repo, type(i).__name__) for i in settings}
    (v,) = [p for p in items if p.identity == "id-extra"]
    assert v.group == "V"
    assert "federation detached" in v.steps[0]
    m = [p for p in items if p.group == "M" and repo in p.repos]
    assert m
    assert all(p.steps[0].startswith("Block: the template") for p in m)
    # A blocked template leaves the old federations in place, also in the target state.
    assert not [o for p in m for o in p.operations if isinstance(o, remediation.RemoveFederation)]
    assert not [s for p in m for s in p.steps if "subject template" in s]
    before = replace(tenant, identities=(*tenant.identities, extra))
    after = remediation.apply(before)
    for p in m:
        old = {
            f.subject
            for f in before.identity(p.identity).federations
            if ":environment:" in (f.subject or "")
        }
        assert old <= {f.subject for f in after.identity(p.identity).federations}


def test_job_workflow_ref_without_ids_also_waits_for_the_template(tenant: model.Tenant) -> None:
    """`:job_workflow_ref:` alone does not prove that the federation keeps working."""
    repo = "lindevoort/permits-api"
    old = "lindevoort/other/.github/workflows/old.yml@refs/heads/main"
    without_ids = Federation(
        "detached", GH, f"repo:{repo}:environment:production:job_workflow_ref:{old}"
    )
    with_ids = replace(
        without_ids,
        name="matches",
        subject=f"repo:lindevoort@4242001/permits-api@7001:environment:test:job_workflow_ref:{old}",
    )
    # An extra claim disappears in the central template.
    with_actor = replace(
        with_ids,
        name="actor",
        subject=(with_ids.subject or "").replace(
            ":job_workflow_ref:", ":actor:alice:job_workflow_ref:"
        ),
    )
    for federation_, blocked in ((without_ids, True), (with_actor, True), (with_ids, False)):
        extra = Identity(
            "id-extra", "c9", "p9", "permits", "production", federations=(federation_,)
        )
        _, settings = remediation.plan(replace(tenant, identities=(*tenant.identities, extra)))
        placed = (repo, "SetSubjectTemplate") in {(i.repo, type(i).__name__) for i in settings}
        assert placed is not blocked


TIME = datetime(2026, 10, 21, 9, tzinfo=UTC)


def _secret(start: datetime | None, end: datetime | None, kind: str = "secret") -> Credential:
    return Credential(kind, "s", start, end)


def _on(tenant: model.Tenant, *objects: DirectoryObject) -> list[tuple[str, str, str]]:
    """The directory findings (rule, severity, entity) with only these objects."""
    variant = replace(tenant, identities=(), directory=objects)
    return [
        (b.rule, b.severity, b.entity)
        for b in rules.check(variant)
        if b.rule in ("M16", "M17", "M18", "M19")
    ]


@pytest.mark.parametrize(
    ("remaining", "found"),
    [
        (timedelta(0), True),  # expired exactly now
        (timedelta(days=30), True),
        (timedelta(days=30, seconds=1), False),
    ],
)
@pytest.mark.parametrize("kind", ["secret", "certificate"])
def test_m16_expired_or_about_to_expire(
    tenant: model.Tenant, remaining: timedelta, found: bool, kind: str
) -> None:
    c = _secret(TIME - timedelta(days=90), TIME + remaining, kind)
    for o in ("app", "spn", "blueprint"):
        findings = _on(tenant, DirectoryObject("x", o, "c", "p", (c,), 1, 1, 0))
        assert findings == ([("M16", "medium", "x")] if found else []), o


def test_m17_only_a_long_lived_secret_on_an_app_registration(tenant: model.Tenant) -> None:
    long = _secret(TIME - timedelta(days=1), TIME + timedelta(days=364))
    short = _secret(TIME, TIME + timedelta(days=364))
    app = DirectoryObject("x", "app", "c", "p", (long,), 1, None, 0)
    assert _on(tenant, app) == [("M17", "medium", "x")]
    assert _on(tenant, replace(app, credentials=(short,))) == []
    # A certificate, or a service principal without a registration here, is not this rule.
    assert _on(tenant, replace(app, credentials=(replace(long, kind="certificate"),))) == []
    assert _on(tenant, replace(app, kind="spn")) == []
    # An expired secret gives nobody access any more: only M16.
    old = _secret(TIME - timedelta(days=700), TIME - timedelta(days=1))
    assert _on(tenant, replace(app, credentials=(old,))) == [("M16", "medium", "x")]
    for role, severity in (("Reader", "high"), ("Owner", "critical")):
        granted = replace(app, assignments=(Assignment(role, PROD),))
        assert _on(tenant, granted) == [("M17", severity, "x")], role


def test_m18_the_registration_answers_for_its_own_service_principal(tenant: model.Tenant) -> None:
    app = DirectoryObject("x", "app", "c", "p", (), 1)
    own = DirectoryObject("x-sp", "spn", "c", "p", (), 0)
    assert _on(tenant, app, own) == []
    assert _on(tenant, replace(app, owners=0), own) == [("M18", "medium", "x")]
    assert _on(tenant, app, replace(own, client_id="elsewhere")) == [("M18", "medium", "x-sp")]


def test_m19_blueprint_and_agent_need_a_sponsor(tenant: model.Tenant) -> None:
    for kind in ("blueprint", "agent"):
        o = DirectoryObject("x", kind, credentials=(), sponsors=0)
        assert _on(tenant, o) == [("M19", "high", "x")], kind
        assert _on(tenant, replace(o, sponsors=1)) == [], kind


def test_unreadable_never_counts_as_safe(tenant: model.Tenant) -> None:
    """None gives a finding and a coverage line, both for a list and for a missing date."""
    good = _secret(TIME, TIME + timedelta(days=90))
    app = DirectoryObject("x", "app", "c", "p", (good,), 1, None, 0)
    assert _on(tenant, app) == []
    for change, rule in (
        ({"credentials": None}, "M16"),
        ({"credentials": (replace(good, end=None),)}, "M16"),
        ({"credentials": (replace(good, start=None),)}, "M16"),
        ({"owners": None}, "M18"),
        ({"kind": "agent", "sponsors": None}, "M19"),
    ):
        unknown = replace(app, **change)
        assert _on(tenant, unknown) == [(rule, "medium", "1 object(s)")], change
        variant = replace(tenant, directory=(unknown,))
        assert f"1 object(s) not verified ({rule})." in report.coverage(variant, []), change
    # Without a time of measurement no date can be judged.
    assert _on(replace(tenant, timestamp=None), app) == [("M16", "medium", "1 object(s)")]


def test_coverage_names_what_was_not_collected(tenant: model.Tenant) -> None:
    def lines(**fields: bool) -> str:
        return "\n".join(
            report.coverage(replace(tenant, coverage=model.Coverage(**fields)), [])  # ty: ignore
        )

    assert "App registrations, service principals and agent identities: not checked" in lines()
    assert "Agent ID identities: could not be read" in lines(apps=True)
    assert "could not be read" not in lines(apps=True, agents=True)


def test_after_remediation_only_remaining_findings(tenant: model.Tenant) -> None:
    remediated = remediation.apply(tenant)
    u = federation.urgency(remediated)
    assert not u.people
    assert not u.agents
    assert sorted(b.rule for b in rules.check(remediated)) == [
        "M06",
        "M06",
        "M07",
        "M07",
        "M07",
        "M08",
        "M13",
        # The remediation plan covers federations and roles; these stay as advice per finding.
        "M16",
        "M16",
        "M17",
        "M18",
        "M19",
        "M19",
    ]
    assert not [b for b in rules.check(remediated) if b.severity == "critical"]
    for repo in remediated.repos:
        assert all(
            o.reviewers and o.prevent_self_review and not o.admins_bypass for o in repo.environments
        )
    platform = remediated.repo("lindevoort/platform")
    assert platform is not None
    assert not workflows.contract_errors(platform, ".github/workflows/deploy.yml")


@pytest.mark.parametrize(
    ("old", "new", "error"),
    [
        ("cancel-in-progress: false", "cancel-in-progress: true", "concurrency"),
        ("    steps:\n", "    continue-on-error: true\n    steps:\n", "continue-on-error"),
        # The job `if`: `||` binds weaker than `&&`.
        ("      github.ref ==", "      true || github.ref ==", "job `if`"),
        (
            "      github.ref == 'refs/heads/main' &&",
            "      !(github.ref == 'refs/heads/main') &&",
            "job `if`",
        ),
        ("      github.ref == 'refs/heads/main' &&", "      (github.ref != '') &&", "job `if`"),
        ('["push","workflow_dispatch"]', '["push","pull_request"]', "job `if`"),
    ],
)
def test_m15_deploy_workflow_outside_the_contract(
    tenant: model.Tenant, old: str, new: str, error: str
) -> None:
    remediated = remediation.apply(tenant)
    platform = remediated.repo("lindevoort/platform")
    assert platform is not None
    path = ".github/workflows/deploy.yml"
    assert old in platform.workflows[path]
    changed = replace(
        platform,
        workflows=dict(platform.workflows) | {path: platform.workflows[path].replace(old, new, 1)},
    )
    repos = tuple(changed if r.name == platform.name else r for r in remediated.repos)
    m15 = [b for b in rules.check(replace(remediated, repos=repos)) if b.rule == "M15"]
    assert [b.entity for b in m15] == [f"lindevoort/platform/{path}@refs/heads/main"]
    assert error in m15[0].explanation
    assert workflows.central(repos) is None


def test_report(tenant: model.Tenant) -> None:
    items, settings = remediation.plan(tenant)
    text = report.markdown(tenant, federation.urgency(tenant), rules.check(tenant), items, settings)
    assert text.startswith("# Urgency report")
    assert "| M05 | critical | 4 |" in text
    assert "- Group B: 3x." in text
    assert "- Group M: 3x." in text
    assert text.count("\n1. ") == 1


def test_report_without_agents() -> None:
    u = federation.Urgency(frozenset({"a", "b"}), frozenset(), frozenset({"id"}))
    assert report.headline(u).startswith("2 people can")


def test_incomplete_tenant_snapshot(tmp_path: Path) -> None:
    with pytest.raises(model.TenantError, match=r"No tenant\.yaml"):
        model.load(tmp_path)
    (tmp_path / "tenant.yaml").write_text("name: x\n", encoding="utf-8")
    with pytest.raises(model.TenantError, match="Required field"):
        model.load(tmp_path)


def test_scope_and_identity(tenant: model.Tenant) -> None:
    scope = tenant.scope(f"{PROD}/resourceGroups/rg-x/providers/a/b")
    assert scope is not None
    assert scope.environment == "production"
    assert tenant.scope("/subscriptions/unknown") is None
    assert not model.within(f"{PROD}0", PROD)
    with pytest.raises(model.TenantError):
        tenant.identity("does-not-exist")


def test_access_to_an_environment(tenant: model.Tenant) -> None:
    repo = replace(tenant.repos[0], admins=("adm",), writers=("anouk", "bram"))
    assert federation.access(None, "main", repo) is None
    assert federation.access(Environment("p"), "main", repo) is None
    assert federation.access(Environment("p", branches=("main",)), None, repo) == frozenset()
    assert federation.access(Environment("p", ("anouk",), ("release/*",)), "release/1", repo) == {
        "anouk",
        "adm",
    }
    strict = Environment("p", ("anouk",), ("main",), prevent_self_review=True, admins_bypass=False)
    assert federation.access(strict, "main", repo) == frozenset()
    bypassable = replace(strict, admins_bypass=True)
    assert federation.access(bypassable, "main", repo) == {"adm"}
    # A tag policy lets a tag through (the pusher picks the name), but no branch with that name.
    tags = Environment("p", branches=("main", "tag:v*"))
    assert federation.access(tags, "tag:x", repo) is None
    assert federation.access(tags, "tag:v*", repo) is None
    assert federation.access(Environment("p", branches=("main",)), "tag:x", repo) == frozenset()
    assert federation.access(tags, "v1", repo) == frozenset()
