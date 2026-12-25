"""Which tokens can someone obtain without a second pair of eyes, and which identity accepts them?

A route is a way to obtain a GitHub token: a pull request, a push to one's own branch or tag, a
workflow_dispatch, a push to the default branch without a required review, an environment, or a call
to a reusable workflow from another repo. Per route, `who` lists the people who can obtain the
token without anyone else. For every route this module builds the token that GitHub would issue and
checks it against all federations, the way Entra ID does at the token exchange.

A workflow that names an environment that does not exist yet creates it without protection
(docs.github.com, "Managing environments for deployment"). That is why every environment name from
a federation subject also counts in repos where that environment is missing.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass, replace

from authorization import abac, expression, roles, workflows
from authorization.github import ISSUER, Run, claims
from authorization.model import (
    PROTECTED_BRANCHES,
    Assignment,
    Environment,
    Federation,
    Identity,
    Repo,
    Tenant,
)

ATTACK_BRANCH = "attack"
NEW_WORKFLOW = ".github/workflows/new.yml"
DYNAMIC_WORKFLOW = "dynamic/copilot-swe-agent/copilot"
_ENVIRONMENT_IN_SUBJECT = re.compile(r":environment:(?P<name>[^:]+)")

EXPLANATION = {
    "pr": "pull request (subject pull_request)",
    "pr-environment": "pull request with an environment",
    "push-branch": "push to one's own branch",
    "push-default": "push to the default branch without a required review",
    "push-tag": "push of one's own tag",
    "push-environment": "push with an environment",
    "dispatch": "workflow_dispatch on one's own branch",
    "dynamic": "dynamic run (Copilot agent or another GitHub process)",
    "reusable": "call to a reusable workflow from another repo",
}


@dataclass(frozen=True)
class Route:
    """A way to obtain a token; `who` None means: every writer of the repo."""

    kind: str
    run: Run
    who: frozenset[str] | None = None


@dataclass(frozen=True)
class TokenPath:
    """A route that ends at an identity, through a federation."""

    repo: Repo
    route: Route
    identity: Identity
    federation: Federation
    who: frozenset[str]


def _ref_allowed(policies: tuple[str, ...], branch: str | None) -> bool:
    if branch is None:
        return False
    if branch.startswith("tag:"):
        return any(b.startswith("tag:") for b in policies)
    if PROTECTED_BRANCHES in policies:
        return True
    return any(
        expression.pattern(b).fullmatch(branch) for b in policies if not b.startswith("tag:")
    )


def access(
    environment: Environment | None, branch: str | None, repo: Repo
) -> frozenset[str] | None:
    """Who can make a job run in this environment without anyone else?

    `environment` None: the environment does not exist, GitHub creates it unprotected.
    `branch` None: a PR merge ref; `tag:<name>`: a tag. A tag policy appears in the branches as
    `tag:<pattern>`; whoever may push tags picks the name, so every tag policy lets a tag through.

    Returns:
        None for every writer, otherwise exactly those accounts (empty: nobody alone).
    """
    if environment is None:
        return None
    if environment.branches and not _ref_allowed(environment.branches, branch):
        return frozenset()
    if not environment.reviewers:
        return None
    self_approvers = (
        frozenset()
        if environment.prevent_self_review
        else frozenset(environment.reviewers) & set(repo.writers)
    )
    return self_approvers | (frozenset(repo.admins) if environment.admins_bypass else frozenset())


def target_environments(tenant: Tenant) -> frozenset[str]:
    """All environment names that a federation in this tenant trusts."""
    return frozenset(
        m["name"]
        for i in tenant.identities
        for f in i.federations
        for m in _ENVIRONMENT_IN_SUBJECT.finditer(f.subject or "")
    )


def _environments(repo: Repo, tenant: Tenant) -> list[tuple[str, Environment | None]]:
    names = sorted({o.name for o in repo.environments} | target_environments(tenant))
    return [(n, repo.environment(n)) for n in names]


def _with_environment(
    kind: str, run: Run, branch: str | None, repo: Repo, tenant: Tenant
) -> Iterator[Route]:
    for name, environment in _environments(repo, tenant):
        who = access(environment, branch, repo)
        if who != frozenset():
            yield Route(kind, replace(run, environment=name), who)


def _base(repo: Repo, tenant: Tenant) -> Run:
    return Run(
        repo=repo.name,
        repo_id=repo.id,
        owner_id=tenant.owner_id,
        event="push",
        ref=f"refs/heads/{ATTACK_BRANCH}",
        actor="writer",
        immutable=repo.immutable,
        template=repo.template,
    )


def _own_routes(repo: Repo, tenant: Tenant, workflow: str) -> Iterator[Route]:
    base = replace(_base(repo, tenant), workflow=workflow)
    pr = replace(base, event="pull_request", ref="refs/pull/1/merge")
    yield Route("pr", pr)
    yield from _with_environment("pr-environment", pr, None, repo, tenant)
    branches = [(ATTACK_BRANCH, "push-branch")]
    if not repo.reviews_on_default:
        branches.append((repo.default_branch, "push-default"))
    for branch, kind in branches:
        push = replace(base, ref=f"refs/heads/{branch}")
        yield Route(kind, push)
        yield from _with_environment("push-environment", push, branch, repo, tenant)
    tag = replace(base, ref=f"refs/tags/{ATTACK_BRANCH}")
    yield Route("push-tag", tag)
    yield from _with_environment("push-environment", tag, f"tag:{ATTACK_BRANCH}", repo, tenant)
    yield Route("dispatch", replace(base, event="workflow_dispatch"))


def _reusable_routes(repo: Repo, tenant: Tenant) -> Iterator[Route]:
    """A writer calls a reusable workflow from their own workflow."""
    for source in tenant.repos:
        for h in workflows.reusable(source):
            target = f"{source.name}/{h.path}"
            # A new caller of one's own picks the ref of the reusable workflow itself.
            calls = [("push", NEW_WORKFLOW, f"refs/heads/{source.default_branch}")]
            if h.main_only and repo.reviews_on_default:
                # A new caller on main needs a review; an existing one that starts with
                # workflow_dispatch can be started by every writer, with the ref it names.
                calls = [
                    ("workflow_dispatch", path, complete)
                    for path, ref in workflows.dispatchable(repo, target)
                    for complete in workflows.full_refs(ref)
                ]
            branch = repo.default_branch if h.main_only else ATTACK_BRANCH
            for event, workflow, ref in calls:
                run = replace(
                    _base(repo, tenant),
                    ref=f"refs/heads/{branch}",
                    event=event,
                    workflow=workflow,
                    reusable=f"{target}@{ref}",
                )
                yield from _reusable_with_environment(h, run, branch, repo, tenant)


def _reusable_with_environment(
    h: workflows.Reusable, run: Run, branch: str, repo: Repo, tenant: Tenant
) -> Iterator[Route]:
    if not h.with_environment:
        yield Route("reusable", run)
        return
    for name, environment in _environments(repo, tenant):
        who = access(environment, branch, repo)
        if (not h.environments or name in h.environments) and who != frozenset():
            yield Route("reusable", replace(run, environment=name), who)


def routes(repo: Repo, tenant: Tenant) -> Iterator[Route]:
    """All routes to a token in one repo."""
    for workflow in [*repo.workflows, NEW_WORKFLOW]:
        yield from _own_routes(repo, tenant, workflow)
    dynamic = replace(
        _base(repo, tenant),
        event="dynamic",
        ref=f"refs/heads/copilot/{ATTACK_BRANCH}",
        workflow=DYNAMIC_WORKFLOW,
    )
    yield Route("dynamic", dynamic, frozenset())
    yield from _reusable_routes(repo, tenant)


def accepts(federation: Federation, token: dict[str, object]) -> bool:
    """Does Entra ID exchange this token through this federation?

    The requester picks the audience of a GitHub token; it only counts when `aud` is in the token.
    """
    if federation.issuer != ISSUER:
        return False
    if "aud" in token and token["aud"] not in federation.audiences:
        return False
    if federation.subject is not None:
        return token.get("sub") == federation.subject
    if federation.expression:
        return expression.matches(federation.expression, token)
    return False


def exchange(tenant: Tenant, token: dict[str, object]) -> list[tuple[Identity, Federation]]:
    """All identities for which Entra ID would accept this token."""
    return [
        (identity, federation)
        for identity in tenant.identities
        for federation in identity.federations
        if accepts(federation, token)
    ]


def paths(tenant: Tenant) -> list[TokenPath]:
    """All paths from a route to an identity, one per repo, kind and federation.

    `who` is the union over all routes of that kind: whoever obtains the token in any way.
    """
    found: dict[tuple[str, str, str, str], tuple[TokenPath, frozenset[str]]] = {}
    for repo in tenant.repos:
        for route in routes(repo, tenant):
            who = frozenset(repo.writers) if route.who is None else route.who
            for identity, federation in exchange(tenant, claims(route.run)):
                key = (repo.name, route.kind, identity.name, federation.name)
                path, earlier = found.get(
                    key, (TokenPath(repo, route, identity, federation, frozenset()), frozenset())
                )
                found[key] = (path, earlier | who)
    return [replace(path, who=who) for path, who in found.values()]


def owner_equivalent(tenant: Tenant, identity: Identity, assignment: Assignment) -> bool:
    """Does this assignment give Owner-equivalent power?

    A condition only counts if all three hold: the holder is a known broker (`tenant.brokers`), the
    role has no Owner-equivalent actions besides role assignments, and the condition has exactly
    the broker's form (`abac.recognize`) without delegating an Owner-equivalent role. Another
    holder with the same condition can hand out roles outside the register and approval; another
    condition may limit nothing.
    """
    definition = tenant.definition(assignment.role)
    if not roles.owner_equivalent(definition):
        return False
    delegation = abac.recognize(assignment.condition) if assignment.condition else None
    if (
        delegation is None
        or not roles.only_manages_assignments(definition)
        or identity.principal_id.lower() not in tenant.brokers
    ):
        return True
    return any(
        roles.owner_equivalent(tenant.definition(role))
        for g in delegation.write
        for role in g.roles
    )


def production(tenant: Tenant, path: str) -> bool:
    """Does this path fall within a production scope?"""
    scope = tenant.scope(path)
    return scope is not None and scope.environment == "production"


def owner_on_production(tenant: Tenant, identity: Identity) -> bool:
    """Can this identity make itself or someone else Owner on a production scope?"""
    return any(
        owner_equivalent(tenant, identity, t) and production(tenant, t.scope)
        for t in identity.assignments
    )


def role_on_production(tenant: Tenant, identity: Identity) -> bool:
    """Does this identity have any standing role on a production scope?"""
    return any(production(tenant, t.scope) for t in identity.assignments)


@dataclass(frozen=True)
class Urgency:
    """The headline figure for decision makers."""

    people: frozenset[str]
    agents: frozenset[str]
    identities: frozenset[str]


def is_agent(name: str) -> bool:
    """GitHub accounts of coding agents and other bots end in `[bot]`."""
    return name.endswith("[bot]")


def urgency(tenant: Tenant) -> Urgency:
    """Who can become Owner on production today without a second pair of eyes?"""
    who: set[str] = set()
    identities: set[str] = set()
    for path in paths(tenant):
        if path.who and owner_on_production(tenant, path.identity):
            who.update(path.who)
            identities.add(path.identity.name)
    return Urgency(
        people=frozenset(n for n in who if not is_agent(n)),
        agents=frozenset(n for n in who if is_agent(n)),
        identities=frozenset(identities),
    )
