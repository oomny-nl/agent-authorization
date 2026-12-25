"""The broker's decision: a pure function of token, GitHub facts and policy.

The broker trusts the token only for which job this is. Whether the job may deploy, it reads from
GitHub itself: the job (run, attempt, commit, status, start time), the reviews of the deployment,
the current protection of the environment and the default branch. A lease belongs to exactly one
approved job and expires at `started_at + duration`, no matter when it is requested.
"""

import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta

from authorization.broker.access import AccessRequest
from authorization.broker.source import Approval, Job, Protection
from authorization.central_policy import CentralPolicy, Registration
from authorization.model import within

NAMESPACE = uuid.UUID("0b7a3c1e-6d2f-4e58-9a41-6c1d2e3f4a5b")


class RequestDeniedError(Exception):
    """The broker denies; the reason goes back to the workflow and into the log."""


@dataclass(frozen=True)
class Facts:
    """What the broker has fetched from GitHub about the job."""

    job: Job
    approvals: tuple[Approval, ...]
    protection: Protection | None
    default_branch: str
    # access.yaml at `job.head_sha`
    requests: dict[str, AccessRequest]


@dataclass(frozen=True)
class Decision:
    """What the broker assigns: roles (GUID, scope) to one work identity, until `expires`."""

    registration: Registration
    roles: tuple[tuple[str, str], ...]
    expires: datetime
    grant_id: str
    request: str


Check = Callable[[], str | None]


def _first(checks: Iterable[Check]) -> None:
    """Run the checks in order; the first reason denies and later checks do not run."""
    for check in checks:
        reason = check()
        if reason:
            raise RequestDeniedError(reason)


def _deny_if(condition: bool, reason: str) -> str | None:
    return reason if condition else None


def _registration(policy: CentralPolicy, token: dict[str, object]) -> Registration:
    repo, environment = str(token.get("repository", "")), token.get("environment")
    if not environment:
        raise RequestDeniedError("The job has no environment; only deploy.yml with an environment.")
    registration = policy.registration(repo, str(environment))
    if registration is None:
        raise RequestDeniedError(f"{repo} has no registration for environment {environment!r}.")
    return registration


def _check_token(
    policy: CentralPolicy, r: Registration, token: dict[str, object]
) -> Iterable[Check]:
    workflow_sha = str(token.get("job_workflow_sha", ""))
    yield lambda: _deny_if(
        str(token.get("repository_id")) != r.repository_id,
        "repository_id differs from the policy: renamed or recreated repo?",
    )
    yield lambda: _deny_if(
        str(token.get("repository_owner_id")) != policy.owner_id,
        "repository_owner_id differs from the policy.",
    )
    yield lambda: _deny_if(
        token.get("event_name") not in policy.allowed_events,
        f"Event {token.get('event_name')!r} never gets rights "
        f"(only {', '.join(sorted(policy.allowed_events))}).",
    )
    yield lambda: _deny_if(
        token.get("ref") != f"refs/heads/{r.default_branch}",
        f"Ref {token.get('ref')!r} is not the default branch {r.default_branch}.",
    )
    yield lambda: _deny_if(
        token.get("job_workflow_ref") != policy.deploy_workflow,
        f"Job runs in {token.get('job_workflow_ref')!r}, not in {policy.deploy_workflow}.",
    )
    yield lambda: _deny_if(
        bool(policy.deploy_workflow_shas) and workflow_sha not in policy.deploy_workflow_shas,
        f"job_workflow_sha {workflow_sha[:7]} is not in deploy_workflow_shas.",
    )
    yield lambda: _deny_if(
        policy.require_github_hosted and token.get("runner_environment") != "github-hosted",
        "The policy requires a GitHub-hosted runner.",
    )


def _check_job(token: dict[str, object], job: Job) -> Iterable[Check]:
    yield lambda: _deny_if(
        (str(job.run_id), str(job.run_attempt), job.head_sha)
        != (str(token.get("run_id")), str(token.get("run_attempt")), token.get("sha")),
        "The job in GitHub does not belong to this token (run, attempt or commit differs).",
    )
    yield lambda: _deny_if(
        job.run_attempt != 1,
        "A repeated attempt gets no rights: start a new run, with a new approval.",
    )
    yield lambda: _deny_if(
        job.status != "in_progress", f"The job is {job.status}, not in progress."
    )


def _check_protection(r: Registration, b: Protection | None, default: str) -> Iterable[Check]:
    yield lambda: _deny_if(
        default != r.default_branch,
        f"Default branch is {default}, the policy says {r.default_branch}.",
    )
    yield lambda: _deny_if(b is None, f"Environment {r.environment} does not exist in GitHub.")
    yield lambda: _deny_if(b is not None and b.reviewers == 0, "The environment has no reviewers.")
    yield lambda: _deny_if(
        b is not None and not b.prevent_self_review,
        "The environment allows self-review (prevent_self_review is off).",
    )
    yield lambda: _deny_if(
        b is not None and b.admins_bypass,
        "Admins can bypass the protection of the environment (can_admins_bypass).",
    )
    yield lambda: _deny_if(
        b is not None and b.branches != (r.default_branch,),
        f"The deployment branch policy is not exactly [{r.default_branch}].",
    )


def _approved(policy: CentralPolicy, g: Approval, actor_id: str, environment: str) -> bool:
    return (
        g.state == "approved"
        and environment in g.environments
        and g.kind == "User"
        and str(g.user_id) != actor_id
        and not g.login.endswith("[bot]")
        and g.login not in policy.agents
    )


def _check_approval(
    policy: CentralPolicy,
    token: dict[str, object],
    approvals: tuple[Approval, ...],
    environment: str,
) -> Iterable[Check]:
    actor_id = str(token.get("actor_id"))
    yield lambda: _deny_if(
        any(g.state == "rejected" and environment in g.environments for g in approvals),
        "The deployment was rejected.",
    )
    yield lambda: _deny_if(
        not any(_approved(policy, g, actor_id, environment) for g in approvals),
        "No approval by a person other than whoever started the run (no bot, no agent).",
    )


def _roles(
    policy: CentralPolicy, r: Registration, request: AccessRequest, environment: str
) -> tuple[tuple[str, str], ...]:
    _first(
        [
            lambda: _deny_if(
                request.environment != environment,
                f"Request {request.name} is for {request.environment}, the job for {environment}.",
            ),
            lambda: _deny_if(
                request.duration_minutes > policy.max_duration_minutes,
                f"Duration {request.duration_minutes} min is longer than "
                f"{policy.max_duration_minutes} min.",
            ),
        ]
    )
    allowed = {policy.catalog.id(x).lower() for x in r.roles}
    result = []
    for role, scope in request.roles:
        role_id = _role_id(policy, role)
        _first(
            [
                lambda role=role, role_id=role_id: _deny_if(
                    role_id.lower() not in allowed,
                    f"Role {role!r} is not in the registration of {r.repo} {r.environment}.",
                ),
                lambda scope=scope: _deny_if(
                    not any(within(scope, s) for s in r.scopes),
                    f"Scope {scope} is outside the scopes of {r.repo} {r.environment}.",
                ),
            ]
        )
        result.append((role_id, scope))
    return tuple(result)


def _role_id(policy: CentralPolicy, role: str) -> str:
    try:
        return policy.catalog.id(role)
    except KeyError as error:
        raise RequestDeniedError(f"Unknown role {role!r}.") from error


def grant_id(token: dict[str, object], request: str) -> str:
    """One ID per job and request: the same job gets the same grant when it repeats."""
    parts = [token.get(k) for k in ("repository", "run_id", "run_attempt", "check_run_id", "sha")]
    return str(uuid.uuid5(NAMESPACE, "|".join(map(str, [*parts, request]))))


def decide(
    policy: CentralPolicy,
    token: dict[str, object],
    name: str,
    facts: Facts,
    now: datetime,
) -> Decision:
    """Decide on a request.

    Raises:
        RequestDeniedError: with the first reason why the request does not go ahead.
    """
    r = _registration(policy, token)
    _first(_check_token(policy, r, token))
    _first(_check_job(token, facts.job))
    _first(_check_protection(r, facts.protection, facts.default_branch))
    _first(_check_approval(policy, token, facts.approvals, r.environment))
    request = facts.requests.get(name)
    if request is None:
        raise RequestDeniedError(
            f"Request {name!r} is not in access.yaml at commit {facts.job.head_sha[:7]}."
        )
    roles = _roles(policy, r, request, r.environment)
    expires = facts.job.started_at + timedelta(minutes=request.duration_minutes)
    if now >= expires:
        raise RequestDeniedError(
            "The job had already run longer than the duration of the request (queue or approval "
            "took too long); start a new run."
        )
    return Decision(r, roles, expires, grant_id(token, name), name)
