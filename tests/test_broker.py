"""The broker without a network: decision, access.yaml, register, ARM client and cleaner."""

import threading
import uuid
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from authorization import central_policy
from authorization.broker import access, cleaner
from authorization.broker.decision import Facts, RequestDeniedError, decide, grant_id
from authorization.broker.rbac import (
    AlreadyExistsError,
    AzureArm,
    AzureDeniedError,
    Lease,
    RoleAssignment,
    build_assignment,
    description,
)
from authorization.broker.register import Register, RegisterError, Reservation
from authorization.broker.source import Approval, GitHubSource, Job, Protection
from authorization.github import CENTRAL_TEMPLATE, Run, claims
from tests.conftest import LINDEVOORT, PERMITS

PROD = "/subscriptions/0a1b2c3d-0000-4000-8000-000000000001"
RG = f"{PROD}/resourceGroups/rg-permits"
ROLE_DEFINITIONS = "/providers/Microsoft.Authorization/roleDefinitions/"
NOW = datetime(2026, 10, 22, 12, tzinfo=UTC)
SHA = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
REQUESTS = access.parse((LINDEVOORT / "access" / "permits-api.yaml").read_text(encoding="utf-8"))
ANOUK = Approval("approved", ("production",), "anouk", 2001, "User")


def _token(policy: central_policy.CentralPolicy, **fields: object) -> dict[str, object]:
    base: dict[str, object] = {
        "repo": PERMITS,
        "repo_id": 7001,
        "owner_id": 4242001,
        "event": "push",
        "ref": "refs/heads/main",
        "environment": "production",
        "actor": "bram",
        "actor_id": 1002,
        "run_id": 10,
        "check_run_id": 1,
        "sha": SHA,
        "immutable": True,
        "reusable": policy.deploy_workflow,
        "template": CENTRAL_TEMPLATE,
    }
    return claims(Run(**(base | fields)))  # ty: ignore[invalid-argument-type]


def _facts(**fields: object) -> Facts:
    base = Facts(
        job=Job(10, 1, SHA, "in_progress", NOW - timedelta(minutes=2)),
        approvals=(ANOUK,),
        protection=Protection(1, True, False, ("main",)),
        default_branch="main",
        requests=REQUESTS,
    )
    return replace(base, **fields)


def test_deploy_is_granted(policy: central_policy.CentralPolicy) -> None:
    token = _token(policy)
    decision = decide(policy, token, "deploy-production", _facts(), NOW)
    assert [policy.catalog.name(r) for r, _ in decision.roles] == [
        "Deployment Contributor",
        "AcrPush",
    ]
    assert decision.expires == NOW - timedelta(minutes=2) + timedelta(minutes=30)
    assert decision.registration.identity.name == "id-permits-deploy"
    assert decision.grant_id == grant_id(token, "deploy-production")
    assert decision.grant_id != grant_id(_token(policy, check_run_id=2), "deploy-production")


BOT = Approval("approved", ("production",), "coding-agent[bot]", 3001, "Bot")


@pytest.mark.parametrize(
    ("token", "facts", "reason"),
    [
        ({"environment": None}, {}, "no environment"),
        ({"repo": "lindevoort/unknown"}, {}, "no registration"),
        ({"repo_id": 9999}, {}, "repository_id differs"),
        ({"owner_id": 1}, {}, "repository_owner_id differs"),
        ({"event": "pull_request"}, {}, "never gets rights"),
        ({"ref": "refs/heads/attack"}, {}, "is not the default branch"),
        ({"reusable": None}, {}, "not in lindevoort/platform"),
        ({"run_attempt": 2}, {"job": Job(10, 2, SHA, "in_progress", NOW)}, "repeated attempt"),
        ({"run_id": 11}, {}, "does not belong to this token"),
        ({}, {"job": Job(10, 1, SHA, "completed", NOW)}, "not in progress"),
        ({}, {"default_branch": "develop"}, "Default branch is develop"),
        ({}, {"protection": None}, "does not exist in GitHub"),
        ({}, {"protection": Protection(0, True, False, ("main",))}, "no reviewers"),
        ({}, {"protection": Protection(1, False, False, ("main",))}, "prevent_self_review"),
        ({}, {"protection": Protection(1, True, True, ("main",))}, "can_admins_bypass"),
        ({}, {"protection": Protection(1, True, False, None)}, "not exactly"),
        (
            {},
            {"protection": Protection(1, True, False, ("<protected branches>",))},
            "not exactly",
        ),
        ({}, {"approvals": ()}, "No approval"),
        ({"actor_id": 2001}, {}, "No approval"),
        ({}, {"approvals": (BOT,)}, "No approval"),
        ({}, {"approvals": (replace(ANOUK, login="coding-agent"),)}, "No approval"),
        ({}, {"approvals": (replace(ANOUK, environments=("test",)),)}, "No approval"),
        ({}, {"approvals": (ANOUK, replace(ANOUK, state="rejected"))}, "rejected"),
        ({}, {"requests": {}}, "is not in access.yaml"),
        ({}, {"job": Job(10, 1, SHA, "in_progress", NOW - timedelta(minutes=31))}, "longer than"),
    ],
)
def test_refusals(
    policy: central_policy.CentralPolicy,
    token: dict[str, object],
    facts: dict[str, object],
    reason: str,
) -> None:
    with pytest.raises(RequestDeniedError, match=reason):
        decide(policy, _token(policy, **token), "deploy-production", _facts(**facts), NOW)


def test_self_hosted_runner_and_workflow_sha(policy: central_policy.CentralPolicy) -> None:
    token = _token(policy) | {"runner_environment": "self-hosted"}
    with pytest.raises(RequestDeniedError, match="GitHub-hosted"):
        decide(policy, token, "deploy-production", _facts(), NOW)
    pinned = replace(policy, deploy_workflow_shas=frozenset({"b" * 40}))
    token = _token(policy) | {"job_workflow_sha": "c" * 40}
    with pytest.raises(RequestDeniedError, match="deploy_workflow_shas"):
        decide(pinned, token, "deploy-production", _facts(), NOW)


def test_request_stays_within_the_registration(policy: central_policy.CentralPolicy) -> None:
    a = REQUESTS["deploy-production"]
    variants = {
        "Role 'Owner' is not in the registration": replace(a, roles=(("Owner", RG),)),
        "Unknown role": replace(a, roles=(("No Role", RG),)),
        "is outside the scopes": replace(a, roles=(("AcrPush", f"{PROD}/resourceGroups/x"),)),
        "longer than 60": replace(a, duration_minutes=120),
        "is for test": replace(a, environment="test"),
    }
    for reason, request in variants.items():
        with pytest.raises(RequestDeniedError, match=reason):
            decide(policy, _token(policy), "x", _facts(requests={"x": request}), NOW)


def test_access_invalid() -> None:
    role = f"{{role: AcrPush, scope: '{RG}/../rg-shared'}}"
    invalid = (
        "requests:\n  x:\n    roles: []\n",
        "requests: [",
        "requests: {x: 1}",
        f"requests: {{x: {{environment: production, roles: [{role}]}}}}",
    )
    for text in invalid:
        with pytest.raises(access.AccessFileError):
            access.parse(text)
    assert access.parse("") == {}


def _reservation(**fields: object) -> Reservation:
    base = Reservation(
        PERMITS, 10, "production", 1, "u-1", "p", NOW + timedelta(minutes=30), "reserved"
    )
    return replace(base, **fields)


def test_register_binds_the_first_job_of_a_run(tmp_path: Path) -> None:
    register = Register(tmp_path / "r.sqlite")
    register.reserve(_reservation())
    register.reserve(_reservation())  # the same job resumes the same grant
    with pytest.raises(RegisterError, match="already had a grant"):
        register.reserve(_reservation(check_run_id=2, grant_id="u-2"))
    register.mark("u-1", "revoked")
    with pytest.raises(RegisterError, match="already had a grant"):
        register.reserve(_reservation(check_run_id=2, grant_id="u-2"))


def test_register_active_counts_only_running_grants(tmp_path: Path) -> None:
    register = Register(tmp_path / "r.sqlite")
    register.reserve(_reservation())
    register.reserve(_reservation(run_id=11, grant_id="u-2"))
    register.reserve(_reservation(run_id=12, grant_id="u-3", expires=NOW))
    assert [r.grant_id for r in register.active("p", NOW)] == ["u-1", "u-2"]
    register.mark("u-1", "denied")
    register.mark("u-2", "issued")
    assert [r.grant_id for r in register.active("p", NOW)] == ["u-2"]
    assert register.active("p", NOW + timedelta(hours=1)) == []


def test_register_concurrent_one_winner(tmp_path: Path) -> None:
    register = Register(tmp_path / "r.sqlite")
    results: list[str] = []

    def attempt(job: int) -> None:
        try:
            register.reserve(_reservation(check_run_id=job, grant_id=f"u-{job}"))
            results.append("ok")
        except RegisterError:
            results.append("denied")

    threads = [threading.Thread(target=attempt, args=(j,)) for j in range(8)]
    for d in threads:
        d.start()
    for d in threads:
        d.join()
    assert sorted(results) == ["denied"] * 7 + ["ok"]


def test_register_one_broker_instance(tmp_path: Path) -> None:
    first = Register(tmp_path / "r.sqlite")
    first.claim()
    with pytest.raises(RegisterError, match="another broker instance"):
        Register(tmp_path / "r.sqlite").claim()


def test_register_no_resume_after_revoke(tmp_path: Path) -> None:
    register = Register(tmp_path / "r.sqlite")
    register.reserve(_reservation())
    register.mark("u-1", "revoked")
    with pytest.raises(RegisterError, match="revoked"):
        register.reserve(_reservation())


def test_register_unusable(tmp_path: Path) -> None:
    with pytest.raises(RegisterError, match="unusable"):
        Register(tmp_path / "does-not-exist" / "r.sqlite")


LEASE = Lease("0b7a3c1e-6d2f-4e58-9a41-6c1d2e3f4a5b", f"{PERMITS}#10.1", 1, SHA, NOW)


def test_description_carries_the_lease() -> None:
    t = build_assignment(LEASE, RG, "6C2F8A14-3B5D-4E7A-9F10-2A4B6C8D0E01", "p")
    assert t.description.startswith("authorization v=2 grant=")
    assert (t.grant_id, t.run, t.job, t.expires) == (LEASE.grant_id, LEASE.run, 1, NOW)
    assert t.role_id == "6c2f8a14-3b5d-4e7a-9f10-2a4b6c8d0e01"
    assert build_assignment(LEASE, RG.upper(), t.role_id, "P").name == t.name
    assert RoleAssignment("n", RG, "r", "p", "manual").expires is None
    with pytest.raises(ValueError, match="invalid"):
        description(replace(LEASE, run="with space"))
    with pytest.raises(ValueError, match="longer than 512"):
        description(replace(LEASE, run="r" * 600))


def _arm(handler: Callable[[httpx.Request], httpx.Response]) -> AzureArm:
    client = httpx.Client(base_url="https://arm.test", transport=httpx.MockTransport(handler))
    return AzureArm(lambda: "token", "broker", client)


def _item(t: RoleAssignment, through: str = "broker") -> dict[str, object]:
    return {
        "name": t.name,
        "properties": {
            "scope": t.scope,
            "roleDefinitionId": f"{PROD}{ROLE_DEFINITIONS}{t.role_id}",
            "principalId": t.principal_id,
            "description": t.description,
            "createdBy": through,
        },
    }


def test_arm_listing_follows_nextlink_and_filters_on_creator() -> None:
    own = build_assignment(LEASE, RG, "r1", "p")
    foreign = build_assignment(replace(LEASE, job=2), RG, "r2", "p")
    page2 = "https://arm.test/next?skiptoken=x"

    def handler(body: httpx.Request) -> httpx.Response:
        assert body.headers["Authorization"] == "Bearer token"
        if "skiptoken" in str(body.url):
            return httpx.Response(200, json={"value": [_item(foreign, "someone-else")]})
        return httpx.Response(200, json={"value": [_item(own)], "nextLink": page2})

    assert [t.name for t in _arm(handler).listing(PROD)] == [own.name]


@pytest.mark.parametrize(("status", "error"), [(403, AzureDeniedError), (409, AlreadyExistsError)])
def test_arm_assign_translates_denials(status: int, error: type[Exception]) -> None:
    arm = _arm(lambda _: httpx.Response(status, json={"error": {"code": "x"}}))
    with pytest.raises(error):
        arm.assign(build_assignment(LEASE, RG, "r1", "p"))


def test_arm_deleting_what_is_gone_is_no_error_and_get_returns_none() -> None:
    arm = _arm(lambda _: httpx.Response(404))
    t = build_assignment(LEASE, RG, "r1", "p")
    arm.delete(t)
    assert arm.get(t) is None


class _Listing:
    """An Rbac with a fixed list; deleting can fail."""

    def __init__(self, assignments: list[RoleAssignment], fail: set[str] | None = None) -> None:
        self.assignments = assignments
        self._fail = fail or set()
        self.forbidden: set[str] = set()
        self.unreadable: set[str] = set()

    def assign(self, t: RoleAssignment) -> None:
        self.assignments.append(t)

    def get(self, t: RoleAssignment) -> RoleAssignment | None:
        return next((x for x in self.assignments if x.name == t.name), None)

    def delete(self, t: RoleAssignment) -> None:
        if t.name in self._fail:
            raise httpx.ConnectError("gone")
        if t.name in self.forbidden:
            raise AzureDeniedError("403")
        self.assignments.remove(t)

    def listing(self, subscription: str) -> list[RoleAssignment]:
        if subscription in self.unreadable:
            raise httpx.ReadTimeout("slow")
        return [t for t in self.assignments if t.scope.startswith(subscription)]


def test_cleaner_removes_only_expired_leases(policy: central_policy.CentralPolicy) -> None:
    expired = build_assignment(LEASE, RG, "r1", "p")
    running = build_assignment(
        replace(LEASE, job=2, expires=NOW + timedelta(minutes=5)), RG, "r1", "p"
    )
    rbac = _Listing([expired, running])
    assert cleaner.clean_up(policy, rbac, NOW) == cleaner.Result(1, ())
    assert rbac.assignments == [running]
    assert cleaner.count(policy, rbac, RG) == 1
    assert cleaner.count(policy, rbac, f"{PROD}/resourceGroups/rg-cases") == 0


def test_cleaner_reports_leftovers(
    policy: central_policy.CentralPolicy, capsys: pytest.CaptureFixture[str]
) -> None:
    expired = build_assignment(LEASE, RG, "r1", "p")
    rbac = _Listing([expired], fail={expired.name})
    argv = ["--policy", str(LINDEVOORT / "policy.yaml"), "--now", NOW.isoformat()]
    assert cleaner.main(argv, rbac) == 1
    assert expired.id in capsys.readouterr().out
    assert cleaner.main([*argv[:2], "--check", RG], rbac) == 1


def test_cleaner_continues_after_a_403(policy: central_policy.CentralPolicy) -> None:
    first = build_assignment(LEASE, RG, "r1", "p")
    second = build_assignment(replace(LEASE, grant_id=str(uuid.uuid4())), RG, "r1", "p")
    rbac = _Listing([first, second])
    rbac.forbidden = {first.name}
    assert cleaner.clean_up(policy, rbac, NOW) == cleaner.Result(1, (first.id,))
    assert rbac.assignments == [first]


def test_cleaner_continues_when_a_subscription_is_unreadable(
    policy: central_policy.CentralPolicy,
) -> None:
    test_rg = "/subscriptions/0a1b2c3d-0000-4000-8000-000000000002/resourceGroups/rg-permits"
    first, second = (
        build_assignment(LEASE, RG, "r1", "p"),
        build_assignment(LEASE, test_rg, "r1", "p"),
    )
    rbac = _Listing([first, second])
    unreadable = "/".join(RG.split("/")[:3])
    rbac.unreadable = {unreadable}
    assert cleaner.clean_up(policy, rbac, NOW) == cleaner.Result(1, (unreadable,))
    assert rbac.assignments == [first]


def test_source_counts_a_tag_policy() -> None:
    def github(body: httpx.Request) -> httpx.Response:
        if body.url.path.endswith("/deployment-branch-policies"):
            policy = [{"name": "main", "type": "branch"}, {"name": "v*", "type": "tag"}]
            return httpx.Response(200, json={"branch_policies": policy})
        return httpx.Response(
            200,
            json={
                "protection_rules": [],
                "can_admins_bypass": False,
                "deployment_branch_policy": {"custom_branch_policies": True},
            },
        )

    client = httpx.Client(base_url="https://gh.test", transport=httpx.MockTransport(github))
    b = GitHubSource(client).protection(PERMITS, "production")
    assert b is not None
    assert b.branches == ("main", "tag:v*")
