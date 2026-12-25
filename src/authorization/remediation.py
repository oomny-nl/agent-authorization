"""The remediation plan: structured operations per identity and per repo, in a safe order.

The plan consists of operations that `apply` carries out exactly; that way the scan of the target
state proves that the plan closes the routes. Group V comes first: where the usage check is
incomplete (a job requests a token without a recognized login, or calls a reusable workflow from
another repo), "nothing uses this" means nothing. So group A is only "safe to remove within the
coverage that was checked". Group M migrates federations that stay to the immutable central
subject: new federation next to the old one, switch the template, one green run, remove the old one.
"""

import re
from collections import defaultdict
from dataclasses import dataclass, replace

from authorization import federation, rules, workflows
from authorization.github import CENTRAL_TEMPLATE, ISSUER, Run, subject
from authorization.model import Environment, Federation, Identity, Repo, Tenant

GROUPS = {
    "V": "Verify first: the usage has not been checked completely",
    "A": "Remove now: within the checked coverage nothing uses this",
    "B": "Convert first: a workflow relies on it (read identity or broker)",
    "C": "By hand, by the owner: other team or detached federation",
    "M": "Migrate to the immutable central subject",
}
MAX_FEDERATIONS = 20

VERIFICATION = (
    "Count the federations per identity before and after "
    "(az identity federated-credential list ... --query 'length(@)').",
    "terraform plan shows only the removal of the intended federations, nothing else.",
    "Apply on test first, then on production; then count again.",
    "Look back in the sign-in logs of the identity (managed identity sign-ins) for a sign-in "
    "with a PR subject in the past 90 days. If there is one: treat it as an incident.",
    "After switching the subject template: one real run, and compare the `sub` from that token "
    "with the new federation before the old one is removed.",
    "Tell every owning team what has changed and what a PR run can and cannot do now.",
)
_REPO = re.compile(r"^repo:(?P<org>[^:@/]+)(?:@\d+)?/(?P<name>[^:@]+)")


@dataclass(frozen=True)
class RemoveFederation:
    """Remove one federation from an identity."""

    identity: str
    federation: str

    def description(self) -> str:
        """One line for people."""
        return f"Remove federation {self.federation} from {self.identity}."


@dataclass(frozen=True)
class RemoveAssignment:
    """Remove a standing role assignment; from then on the broker gives a lease per job."""

    identity: str
    role: str
    scope: str

    def description(self) -> str:
        """One line for people."""
        return f"Remove standing role {self.role} from {self.identity} on {self.scope}."


@dataclass(frozen=True)
class AddFederation:
    """A federation on the new subject, next to the old one (group M)."""

    identity: str
    name: str
    subject: str

    def description(self) -> str:
        """One line for people."""
        return f"Add federation {self.name} to {self.identity} on {self.subject!r}."


@dataclass(frozen=True)
class ProtectEnvironment:
    """Protect an environment: reviewers, no self-review, no admin bypass, one branch."""

    repo: str
    environment: str
    reviewers: tuple[str, ...]
    branch: str

    @property
    def what(self) -> str:
        """One line for people (also for the report)."""
        return (
            f"Environment {self.environment}: reviewers {', '.join(self.reviewers)}, "
            f"prevent_self_review on, admin bypass off, only {self.branch}."
        )

    def description(self) -> str:
        """One line for people."""
        return f"{self.repo}: {self.what}"


@dataclass(frozen=True)
class SetSubjectTemplate:
    """Set the central, immutable subject template on a repo (REST oidc/customization)."""

    repo: str

    @property
    def what(self) -> str:
        """One line for people (also for the report)."""
        return f"Subject template {list(CENTRAL_TEMPLATE)} with use_immutable_subject."

    def description(self) -> str:
        """One line for people."""
        return f"{self.repo}: {self.what}"


Operation = RemoveFederation | RemoveAssignment | AddFederation
Setting = ProtectEnvironment | SetSubjectTemplate


@dataclass(frozen=True)
class RemediationItem:
    """One identity with its operations and the steps around them."""

    group: str
    identity: str
    team: str
    operations: tuple[Operation, ...]
    repos: tuple[str, ...]
    steps: tuple[str, ...]


def _github(identity: Identity) -> list[Federation]:
    return [f for f in identity.federations if f.issuer == ISSUER]


def _removed_federations(tenant: Tenant) -> tuple[dict[str, set[str]], set[str], set[Setting]]:
    """Per identity the federations to remove, which of them by hand, and the settings.

    A route through an environment is closed by protecting that environment; every other route and
    every (also dormant) PR federation goes away. Detached federations (M11) go away too, but only
    after a manual check.
    """
    removed: dict[str, set[str]] = defaultdict(set)
    settings: set[Setting] = set()
    for path in federation.paths(tenant):
        environment = path.route.run.environment
        if environment and path.who:
            settings.add(_set_environment(path.repo, environment))
        elif not environment:
            removed[path.identity.name].add(path.federation.name)
    manual: set[str] = set()
    for identity in tenant.identities:
        for f in _github(identity):
            if f.subject and rules.PR_SUBJECT.search(f.subject):
                removed[identity.name].add(f.name)
            if f.subject and rules.link_status(tenant, f.subject):
                removed[identity.name].add(f.name)
                manual.add(f"{identity.name}/{f.name}")
    return removed, manual, settings


def _set_environment(repo: Repo, name: str) -> ProtectEnvironment:
    current = repo.environment(name)
    reviewers = current.reviewers if current and current.reviewers else (f"{repo.team}-reviewers",)
    return ProtectEnvironment(repo.name, name, reviewers, repo.default_branch)


def _pipeline(identity: Identity) -> bool:
    return bool(_github(identity))


def _assignments(tenant: Tenant, identity: Identity) -> list[RemoveAssignment]:
    if not _pipeline(identity):
        return []
    return [
        RemoveAssignment(identity.name, t.role, t.scope)
        for t in identity.assignments
        if federation.owner_equivalent(tenant, identity, t)
    ]


def _repos(tenant: Tenant, identity: Identity) -> set[str]:
    repos = {p.repo.name for p in federation.paths(tenant) if p.identity.name == identity.name}
    for f in _github(identity):
        match = _REPO.match(f.subject or "")
        if match:
            repos.add(f"{match['org']}/{match['name']}")
    return repos


def _usage(tenant: Tenant, identity: Identity) -> list[workflows.Usage]:
    return [
        g
        for repo in tenant.repos
        for g in workflows.usage(repo)
        if g.client_id == identity.client_id
    ]


def _incomplete(tenant: Tenant, repos: set[str]) -> list[str]:
    """Reasons why the usage check for these repos is incomplete."""
    reasons = []
    for name in sorted(repos):
        repo = tenant.repo(name)
        if repo is None:
            reasons.append(f"{name} is not in the tenant snapshot")
            continue
        if not repo.workflows_complete:
            reasons.append(f"{name}: the workflows could not be fetched completely")
        reasons += [f"{name}: {w} is not valid YAML" for w in workflows.unreadable(repo)]
        reasons += [
            f"{name}: {j} requests a token without a traceable login"
            for j in workflows.without_login(repo)
        ]
        reasons += [f"{name}: {w} calls {u}" for w, u in workflows.calls(repo)]
    return reasons


def _group(tenant: Tenant, identity: Identity, manual: bool, repos: set[str], relies: bool) -> str:
    teams = {r.name: r.team for r in tenant.repos}
    if manual or any(teams.get(r, identity.team) != identity.team for r in repos):
        return "C"
    if _incomplete(tenant, repos):
        return "V"
    return "B" if relies else "A"


def _steps(group: str, identity: Identity, ops: list[Operation], reasons: list[str]) -> tuple:
    actions = [o.description() for o in ops]
    if group == "V":
        return ("Check first: " + "; ".join(reasons) + ".", *actions)
    if group == "B":
        return (
            "Convert the workflows that use this identity: PRs to a read identity with "
            "Reader, deployments to the central deploy workflow with the broker.",
            "Keep the old route as a fallback until the first green run.",
            *actions,
        )
    if group == "C":
        return (
            f"Hand over to team {identity.team}, or check by hand who added "
            "the federation; do not remove it automatically.",
            *actions,
        )
    return tuple(actions)


def _remediation_item(
    tenant: Tenant, identity: Identity, fics: set[str], manual: set[str]
) -> RemediationItem | None:
    ops: list[Operation] = [RemoveFederation(identity.name, f) for f in sorted(fics)]
    ops += _assignments(tenant, identity)
    if not ops:
        return None
    repos = _repos(tenant, identity)
    usage = _usage(tenant, identity)
    relies = any(not g.environment for g in usage) or (
        any(isinstance(o, RemoveAssignment) for o in ops) and bool(usage)
    )
    is_manual = any(f"{identity.name}/{f}" in manual for f in fics)
    group = _group(tenant, identity, is_manual, repos, relies)
    steps = _steps(group, identity, ops, _incomplete(tenant, repos))
    return RemediationItem(
        group, identity.name, identity.team, tuple(ops), tuple(sorted(repos)), steps
    )


def _protected(repo: Repo, name: str) -> bool:
    """Does the environment meet what the broker requires (D2)?"""
    o = repo.environment(name)
    return (
        o is not None
        and bool(o.reviewers)
        and o.prevent_self_review
        and not o.admins_bypass
        and o.branches == (repo.default_branch,)
    )


def _migration(
    tenant: Tenant, identity: Identity, removed: set[str]
) -> tuple[RemediationItem | None, set[tuple[str, str]]]:
    """Federations that stay and are not on the central subject: a new one next to it (group M).

    The new subject names the central deploy workflow (`workflows.central`); without that workflow
    in the tenant snapshot there is no target and therefore no migration.
    """
    ops: list[Operation] = []
    repos: set[tuple[str, str]] = set()
    central = workflows.central(tenant.repos)
    if central is None:
        return None, set()
    for g in _usage(tenant, identity):
        repo = tenant.repo(g.repo)
        if repo is None or not g.environment or repo.template == CENTRAL_TEMPLATE:
            continue
        run = Run(
            repo.name,
            repo.id,
            tenant.owner_id,
            "push",
            f"refs/heads/{repo.default_branch}",
            workflow=g.workflow,
            environment=g.environment,
            immutable=True,
            reusable=central,
            template=CENTRAL_TEMPLATE,
        )
        new = subject(run)
        if any(f.subject == new for f in identity.federations):
            continue
        ops.append(AddFederation(identity.name, f"{g.environment}-central", new))
        repos.add((repo.name, g.environment))
    if not ops:
        return None, set()
    # The old federations only go after the green run on the new subject; hence last.
    old = {f"repo:{r}:environment:{o}" for r, o in repos}
    ops += [
        RemoveFederation(identity.name, f.name)
        for f in identity.federations
        if f.subject in old and f.name not in removed
    ]
    steps = [o.description() for o in ops if isinstance(o, AddFederation)]
    remaining = len(identity.federations) - len(removed) + len(steps)
    if remaining > MAX_FEDERATIONS:
        steps.insert(
            0, f"Block: {remaining} federations is more than {MAX_FEDERATIONS}; clean up first."
        )
    steps.append(_TEMPLATE_STEP)
    steps += [o.description() for o in ops if isinstance(o, RemoveFederation)]
    item = RemediationItem(
        "M",
        identity.name,
        identity.team,
        tuple(ops),
        tuple(sorted({r for r, _ in repos})),
        tuple(steps),
    )
    return item, repos


def _after_template(
    tenant: Tenant, repo: str, handled: set[tuple[str, str]]
) -> dict[str, list[str]]:
    """What the central template affects on this repo without the plan handling it.

    The template applies to the whole repo: every federation on the old subject of this repo that
    the plan does not remove or replace stops working afterwards. A job with `id-token: write`
    without a traceable login may use such a federation. Per identity (or the repo itself) the
    reasons.
    """
    result: dict[str, list[str]] = defaultdict(list)
    r = tenant.repo(repo)
    for i in tenant.identities:
        for f in _github(i):
            match = _REPO.match(f.subject or "")
            if (
                match
                and f"{match['org']}/{match['name']}".lower() == repo.lower()
                and not (r and _matches_central(r, tenant.owner_id, f.subject or ""))
                and (i.name, f.name) not in handled
            ):
                result[i.name].append(
                    f"federation {f.name} ({f.subject}) stops working after the template on {repo}"
                )
    for j in workflows.without_login(r) if r else ():
        result[repo].append(f"{repo}: {j} requests a token without a traceable login")
    return result


_TEMPLATE_STEP = "Then switch the repo's subject template and wait for one green run."


def _matches_central(repo: Repo, owner_id: int, sub: str) -> bool:
    """Does this federation still work once the repo gets the central template?

    The token then has `<repo with IDs>:<context>:job_workflow_ref:<workflow>`, with as context
    exactly `environment:<name>`, `ref:<ref>` or `pull_request`. Only the form counts: the job
    itself decides which workflow is in it. A `job_workflow_ref` alone is not enough; without the
    IDs in the repo part, or with an extra claim such as `actor`, the subject no longer matches.
    GitHub encodes a colon in a claim value, so a colon always separates claims.
    """
    prefix = subject(
        Run(repo.name, repo.id, owner_id, "push", "", immutable=True, template=("repo",))
    )
    rest = sub[len(prefix) + 1 :] if sub.startswith(prefix + ":") else ""
    context, _, workflow = rest.partition(":job_workflow_ref:")
    return bool(_CENTRAL_CONTEXT.fullmatch(context) and workflow) and ":" not in workflow


_CENTRAL_CONTEXT = re.compile(r"environment:[^:]+|ref:[^:]+|pull_request")


def _block_templates(
    tenant: Tenant, items: list[RemediationItem], settings: set[Setting], removed: dict
) -> None:
    """Switch a template only if the plan handles everything it affects; otherwise group V."""
    handled = {(name, f) for name, fs in removed.items() for f in fs} | {
        (p.identity, o.federation)
        for p in items
        for o in p.operations
        if isinstance(o, RemoveFederation)
    }
    teams = {r.name: r.team for r in tenant.repos}
    for template in sorted(
        (i for i in settings if isinstance(i, SetSubjectTemplate)), key=lambda i: i.repo
    ):
        affected = _after_template(tenant, template.repo, handled)
        if not affected:
            continue
        settings.discard(template)
        for who, reasons in affected.items():
            team = tenant.identity(who).team if who in {i.name for i in tenant.identities} else ""
            items.append(
                RemediationItem(
                    "V",
                    who,
                    team or teams.get(template.repo, "unknown"),
                    (),
                    (template.repo,),
                    ("Check first: " + "; ".join(reasons) + ".",),
                )
            )
        for i, p in enumerate(items):
            if p.group == "M" and template.repo in p.repos:
                block = (
                    f"Block: the template on {template.repo} waits for group V "
                    f"({', '.join(sorted(affected))})."
                )
                # Without the template the old subject stays in use: the old federations stay.
                old = [o for o in p.operations if isinstance(o, RemoveFederation)]
                steps = {o.description() for o in old} | {_TEMPLATE_STEP}
                items[i] = replace(
                    p,
                    operations=tuple(o for o in p.operations if o not in old),
                    steps=(block, *(s for s in p.steps if s not in steps)),
                )


def plan(tenant: Tenant) -> tuple[list[RemediationItem], list[Setting]]:
    """Draw up the remediation plan: operations per identity, plus settings per repo."""
    removed, manual, settings = _removed_federations(tenant)
    items: list[RemediationItem] = []
    for identity in tenant.identities:
        item = _remediation_item(tenant, identity, removed.get(identity.name, set()), manual)
        if item:
            items.append(item)
        migration, pairs = _migration(tenant, identity, removed.get(identity.name, set()))
        if migration:
            items.append(migration)
            settings |= {SetSubjectTemplate(r) for r, _ in pairs}
            for r, o in pairs:
                repo = tenant.repo(r)
                if repo is not None and not _protected(repo, o):
                    settings.add(_set_environment(repo, o))
    _block_templates(tenant, items, settings, removed)
    order = list(GROUPS)
    return (
        sorted(items, key=lambda p: (order.index(p.group), p.identity)),
        sorted(settings, key=lambda i: (i.repo, i.description())),
    )


def _apply_identity(identity: Identity, ops: list[Operation]) -> Identity:
    removed_f = {o.federation for o in ops if isinstance(o, RemoveFederation)}
    removed_a = {(o.role, o.scope) for o in ops if isinstance(o, RemoveAssignment)}
    new = tuple(Federation(o.name, ISSUER, o.subject) for o in ops if isinstance(o, AddFederation))
    return replace(
        identity,
        federations=tuple(f for f in identity.federations if f.name not in removed_f) + new,
        assignments=tuple(t for t in identity.assignments if (t.role, t.scope) not in removed_a),
    )


def _apply_repo(repo: Repo, settings: list[Setting]) -> Repo:
    environments = {o.name: o for o in repo.environments}
    template, immutable = repo.template, repo.immutable
    for i in settings:
        if isinstance(i, ProtectEnvironment):
            environments[i.environment] = Environment(
                i.environment, i.reviewers, (i.branch,), True, False
            )
        else:
            template, immutable = CENTRAL_TEMPLATE, True
    return replace(
        repo,
        environments=tuple(environments.values()),
        template=template,
        immutable=immutable,
    )


def apply(tenant: Tenant) -> Tenant:
    """The target state after carrying out exactly the operations from `plan`."""
    items, settings = plan(tenant)
    per_identity: dict[str, list[Operation]] = defaultdict(list)
    for p in items:
        per_identity[p.identity] += p.operations
    per_repo: dict[str, list[Setting]] = defaultdict(list)
    for i in settings:
        per_repo[i.repo].append(i)
    return replace(
        tenant,
        identities=tuple(_apply_identity(i, per_identity[i.name]) for i in tenant.identities),
        repos=tuple(_apply_repo(r, per_repo[r.name]) for r in tenant.repos),
    )
