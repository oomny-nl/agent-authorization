"""The rules: each with an ID, a severity and advice that a team can carry out itself."""

import re
from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import timedelta

from authorization import abac, expression, federation, roles, workflows
from authorization.federation import EXPLANATION, TokenPath
from authorization.github import ISSUER, workflow_path
from authorization.model import (
    Assignment,
    Attachment,
    Credential,
    DirectoryObject,
    Identity,
    Tenant,
    moment,
    within,
)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2}

RULES = {
    "M01": "Pull request gets a token for this identity",
    "M02": "Environment that one person can pass alone gives a token for this identity",
    "M03": "Branch, tag or dispatch without a required review gives a token for this identity",
    "M04": "Flexible federation without repository_id or repository_owner_id",
    "M05": "Standing Owner-equivalent role (can change role assignments or the Policy safety net)",
    "M06": "Test identity with a role on production",
    "M07": "Role that can read keys outside Entra ID",
    "M08": "Debug logging in a workflow (tokens and secrets in the logs)",
    "M09": "One identity for several repos (shared template)",
    "M10": "Federation on a name-based subject (a repo name can be reused)",
    "M11": "Federation that does not belong to a repo of the own organization",
    "M12": "Pipeline identity sits in a scope where another identity can write",
    "M13": "Identity on compute in a deploy scope, with rights outside that scope",
    "M14": "Federation writer or attacher on a scope with a privileged identity",
    "M15": "Reusable deploy workflow departs from the contract",
    "M16": "Client secret or certificate expired or about to expire",
    "M17": "Long-lived client secret on an app that can use a federation",
    "M18": "App registration or service principal without an owner",
    "M19": "Microsoft Entra Agent ID identity without a sponsor",
}
# Own choice: a month leaves time to replace a credential before it stops working.
EXPIRES_SOON = timedelta(days=30)
# Microsoft Learn recommends less than 12 months for a client secret (source in DESIGN.md).
LONG_LIVED = timedelta(days=365)
_REPO_IN_SUBJECT = re.compile(
    r"^repo:(?P<org>[^:@/]+)(?:@(?P<org_id>\d+))?/(?P<name>[^:@]+)(?:@(?P<repo_id>\d+))?:"
)
_JOB_WORKFLOW = re.compile(r":job_workflow_ref:(?P<ref>\S+)$")
PR_SUBJECT = re.compile(r":pull_request(?::|$)")


@dataclass(frozen=True)
class Finding:
    """A violation of a rule, with advice that can be carried out."""

    rule: str
    severity: str
    entity: str
    explanation: str
    advice: str


def _privileged(tenant: Tenant, identity: Identity) -> bool:
    """Does this identity have a role that does more than read?"""
    return any(not roles.read_only(tenant.definition(t.role)) for t in identity.assignments)


def _severity(tenant: Tenant, identity: Identity) -> str:
    if federation.owner_on_production(tenant, identity):
        return "critical"
    if federation.role_on_production(tenant, identity):
        return "high"
    return "medium"


def _github(identity: Identity) -> Iterator[tuple[str, str]]:
    """(federation name, subject) of the GitHub federations with a fixed subject."""
    for f in identity.federations:
        if f.issuer == ISSUER and f.subject is not None:
            yield f.name, f.subject


_ROUTE_RULE = {
    "pr": "M01",
    "pr-environment": "M02",
    "push-environment": "M02",
    "push-branch": "M03",
    "push-default": "M03",
    "push-tag": "M03",
    "dispatch": "M03",
    "dynamic": "M03",
}
_ROUTE_ADVICE = {
    "M01": "Remove the PR federation; give PRs a separate read identity (see remediation plan).",
    "M02": "Set required reviewers with prevent_self_review on the environment, turn the "
    "admin bypass off and allow only the default branch.",
    "M03": "Federate only through a protected environment and the central deploy workflow.",
}


def _route_rule(path: TokenPath) -> str:
    if path.route.kind == "reusable":
        return "M02" if path.route.run.environment else "M03"
    return _ROUTE_RULE[path.route.kind]


def _who_text(who: set[str]) -> str:
    if not who:
        return "Only a GitHub process starts this run (no person alone)."
    agents = sum(federation.is_agent(w) for w in who)
    return f"{len(who)} account(s) can do this alone, including {agents} coding agent(s)."


def _route_findings(tenant: Tenant, paths: list[TokenPath]) -> list[Finding]:
    groups: dict[tuple[str, str, str], list[TokenPath]] = defaultdict(list)
    for path in paths:
        groups[(_route_rule(path), path.identity.name, path.federation.name)].append(path)
    result = []
    for (rule, name, fic), group in groups.items():
        repos = sorted({p.repo.name for p in group})
        kinds = sorted({EXPLANATION[p.route.kind] for p in group})
        explanation = (
            f"Federation {fic!r} accepts a token after: {'; '.join(kinds)}. "
            f"Repos: {', '.join(repos)}. {_who_text({w for p in group for w in p.who})}"
        )
        severity = _severity(tenant, group[0].identity)
        result.append(Finding(rule, severity, name, explanation, _ROUTE_ADVICE[rule]))
    return result


def _dormant(tenant: Tenant, paths: list[TokenPath]) -> list[Finding]:
    """PR federations that get no token now, but will once the subject format changes."""
    active = {(p.identity.name, p.federation.name) for p in paths}
    return [
        Finding(
            "M01",
            _severity(tenant, identity),
            identity.name,
            f"Federation {fic!r} trusts {subject!r}. Dormant now; active as soon as the repo is "
            "renamed, transferred or moves to another subject format.",
            _ROUTE_ADVICE["M01"],
        )
        for identity in tenant.identities
        for fic, subject in _github(identity)
        if PR_SUBJECT.search(subject) and (identity.name, fic) not in active
    ]


def _m04(tenant: Tenant) -> list[Finding]:
    return [
        Finding(
            "M04",
            "high",
            identity.name,
            f"Expression {fic.expression!r} does not bind to an immutable repo ID.",
            "Replace the expression with a fixed federation on the central subject; otherwise a "
            "renamed or new repo with the same name gets the same token.",
        )
        for identity in tenant.identities
        for fic in identity.federations
        if fic.expression
        and not expression.claims_in(fic.expression) & {"repository_id", "repository_owner_id"}
    ]


def _m05(tenant: Tenant, identity: Identity, t: Assignment, where: str) -> Finding | None:
    if not federation.owner_equivalent(tenant, identity, t):
        return None
    if t.condition and abac.recognize(t.condition) is None:
        explanation = f"{t.role} on {where} with a condition that is not recognized; check by hand."
        severity = "high"
    elif t.condition:
        explanation = (
            f"{t.role} on {where} with the broker's condition, but {identity.name} is not a "
            "known broker or the role gives more than role assignments; it can hand out roles "
            "outside the register and approval."
        )
        severity = "critical" if federation.production(tenant, t.scope) else "high"
    else:
        explanation = f"{t.role} on {where}, permanent."
        severity = "critical" if federation.production(tenant, t.scope) else "high"
    advice = "Remove the standing role; let the broker give a limited role per run."
    return Finding("M05", severity, identity.name, explanation, advice)


def _assignment(tenant: Tenant, identity: Identity, t: Assignment) -> Iterator[Finding]:
    scope = tenant.scope(t.scope)
    on_prod = federation.production(tenant, t.scope)
    where = scope.name if scope else t.scope
    m05 = _m05(tenant, identity, t, where)
    if m05:
        yield m05
    if on_prod and identity.environment not in ("production", "unknown"):
        yield Finding(
            "M06",
            "high",
            identity.name,
            f"Test identity has {t.role} on {where}.",
            "Give test identities roles on test scopes only.",
        )
    if roles.key_reader(tenant.definition(t.role)):
        yield Finding(
            "M07",
            "high" if on_prod else "medium",
            identity.name,
            f"{t.role} on {where}: keys stay valid after the identity is gone.",
            "Disable local keys (Entra-only) or choose a data role.",
        )


def _assignment_rules(tenant: Tenant) -> list[Finding]:
    return [b for i in tenant.identities for t in i.assignments for b in _assignment(tenant, i, t)]


def _m08(tenant: Tenant) -> list[Finding]:
    return [
        Finding(
            "M08",
            "high",
            d.repo,
            f"{d.variable}={d.value} in {d.workflow} ({d.place}).",
            "Remove the debug logging and clean up old run logs and artifacts.",
        )
        for repo in tenant.repos
        for d in workflows.debug_logging(repo)
    ]


def _m09(tenant: Tenant, paths: list[TokenPath]) -> list[Finding]:
    repos: dict[str, set[str]] = defaultdict(set)
    for path in paths:
        repos[path.identity.name].add(path.repo.name)
    return [
        Finding(
            "M09",
            _severity(tenant, tenant.identity(name)),
            name,
            f"Accepts tokens from {len(r)} repos: {', '.join(sorted(r))}.",
            "One identity per repo and environment; rights differ per team.",
        )
        for name, r in repos.items()
        if len(r) > 1
    ]


def _m10(tenant: Tenant) -> list[Finding]:
    """A subject by name trusts every repo that gets that name later."""
    extra = (
        " Every member of the organization can create repos."
        if tenant.org.members_create_repos
        else ""
    )
    result = []
    for identity in tenant.identities:
        for fic, subject in _github(identity):
            match = _REPO_IN_SUBJECT.match(subject)
            if match and match["org_id"] is None:
                result.append(
                    Finding(
                        "M10",
                        "high" if _privileged(tenant, identity) else "medium",
                        identity.name,
                        f"Federation {fic!r} trusts {subject!r}: whoever recreates a deleted or "
                        f"renamed repo with that name gets this token.{extra}",
                        "Turn on the immutable subject (use_immutable_subject) and migrate "
                        "with a new federation next to the old one (remediation group M).",
                    )
                )
    return result


def link_status(tenant: Tenant, subject: str) -> str | None:
    """Does this subject belong to a repo of the own organization? None = yes (M11)."""
    match = _REPO_IN_SUBJECT.match(subject)
    if not match:
        return "unverifiable"
    org_id = match["org_id"]
    if match["org"].lower() != tenant.organization.lower() or (
        org_id is not None and int(org_id) != tenant.owner_id
    ):
        return "external-owner"
    repo = tenant.repo(f"{match['org']}/{match['name']}")
    if repo is None:
        return "detached" if tenant.coverage.repos_complete else "unverifiable"
    if match["repo_id"] is not None and int(match["repo_id"]) != repo.id:
        return "id-mismatch"
    return None


_M11_EXPLANATION = {
    "detached": "the repo does not exist (any more); whoever creates it gets this token",
    "id-mismatch": "the repo that has this name now has another repo ID than the subject",
    "external-owner": "the subject belongs to another organization",
    "unverifiable": "the tenant snapshot does not contain the repo; check impossible",
}


def _m11(tenant: Tenant) -> list[Finding]:
    """Detached federations: never removed automatically, always by hand (remediation group C)."""
    result = []
    for identity in tenant.identities:
        for fic, subject in _github(identity):
            status = link_status(tenant, subject)
            if status:
                result.append(
                    Finding(
                        "M11",
                        "critical" if _severity(tenant, identity) == "critical" else "high",
                        identity.name,
                        f"Federation {fic!r} ({status}): {_M11_EXPLANATION[status]}.",
                        "Check by hand who added this federation and why; "
                        "remove it only after that check (remediation group C).",
                    )
                )
    return result


def _pipeline(tenant: Tenant) -> list[Identity]:
    """Identities with a GitHub federation: whoever obtains their token obtains their rights."""
    return [i for i in tenant.identities if any(f.issuer == ISSUER for f in i.federations)]


def _writers_on(tenant: Tenant, path: str) -> Iterator[tuple[Identity, Assignment]]:
    """Assignments with more than read access on a scope that contains `path`."""
    for i in tenant.identities:
        for t in i.assignments:
            if within(path, t.scope) and not roles.read_only(tenant.definition(t.role)):
                yield i, t


def _m12(tenant: Tenant) -> list[Finding]:
    result = []
    for p in _pipeline(tenant):
        if not p.id:
            continue
        others = sorted({f"{i.name} ({t.role})" for i, t in _writers_on(tenant, p.id)})
        if others:
            result.append(
                Finding(
                    "M12",
                    "high",
                    p.name,
                    f"Sits in a scope where {', '.join(others)} can write; those can attach the "
                    "identity or add a federation to it.",
                    "Put pipeline identities in rg-identities, outside every deploy scope.",
                )
            )
    return result


def _deploy_scopes(tenant: Tenant) -> set[str]:
    return {
        t.scope
        for p in _pipeline(tenant)
        for t in p.assignments
        if not roles.read_only(tenant.definition(t.role))
    }


def _system(k: Attachment) -> Identity:
    """The system-assigned identity of an attachment: only its own roles count."""
    name = f"{k.resource.rsplit('/', 1)[-1]} (system-assigned)"
    return Identity(name, "", k.principal_id, "unknown", "unknown", "system", (), k.assignments)


def _m13(tenant: Tenant) -> list[Finding]:
    """A lease on a scope is code execution as every identity attached to compute there."""
    per_principal = {i.principal_id.lower(): i for i in tenant.identities}
    result = []
    for k in tenant.attachments:
        identity = per_principal.get(k.principal_id.lower()) or _system(k)
        for scope in sorted(s for s in _deploy_scopes(tenant) if within(k.resource, s)):
            outside = sorted({t.scope for t in identity.assignments if not within(t.scope, scope)})
            if outside:
                result.append(
                    Finding(
                        "M13",
                        "critical" if _severity(tenant, identity) == "critical" else "high",
                        identity.name,
                        f"Attached to {k.resource.rsplit('/', 1)[-1]} in deploy scope {scope} and "
                        f"has rights on {', '.join(outside)}.",
                        "Give the workload a runtime identity with rights only within its "
                        "own scope, or remove the rights outside it.",
                    )
                )
    return result


def _m14(tenant: Tenant) -> list[Finding]:
    result = []
    for target in tenant.identities:
        if not target.id or not _privileged(tenant, target):
            continue
        for who, t in _writers_on(tenant, target.id):
            definition = tenant.definition(t.role)
            if who.name == target.name:
                continue
            if roles.federation_writer(definition):
                severity, how = "critical", "add a federation to it"
            elif roles.attacher(definition):
                severity, how = "high", "attach it to compute of its own"
            else:
                continue
            result.append(
                Finding(
                    "M14",
                    severity,
                    who.name,
                    f"{t.role} on {t.scope}: reaches {target.name}, can {how} and obtain its "
                    "rights.",
                    "On scopes with identities, give the role Deployment Contributor (without "
                    "federation rights) and put privileged identities in rg-identities.",
                )
            )
    return result


def _deploy_workflows(tenant: Tenant) -> dict[str, list[str]]:
    """Reusable workflows that federations trust: ref → identities."""
    refs: dict[str, list[str]] = defaultdict(list)
    for identity in tenant.identities:
        for _, subject in _github(identity):
            match = _JOB_WORKFLOW.search(subject)
            if match:
                refs[match["ref"]].append(identity.name)
    return refs


def _m15(tenant: Tenant) -> list[Finding]:
    result = []
    for ref, names in sorted(_deploy_workflows(tenant).items()):
        path, _ = workflow_path(ref)
        repo = tenant.repo("/".join(ref.split("/", 2)[:2]))
        if repo is None or path not in repo.workflows:
            errors = ["the workflow is not in the tenant snapshot; contract cannot be checked"]
        else:
            errors = workflows.contract_errors(repo, path)
        if errors:
            severity = min(
                (_severity(tenant, tenant.identity(n)) for n in names),
                key=lambda e: SEVERITY_ORDER[e],
            )
            result.append(
                Finding(
                    "M15",
                    "critical" if severity == "critical" else "high",
                    ref,
                    f"Trusted by {', '.join(sorted(set(names)))}. " + "; ".join(errors) + ".",
                    "Repair the workflow according to the contract in DESIGN.md; require review on "
                    "the default branch of the platform repo.",
                )
            )
    return result


_OBJECT = {
    "app": "App registration",
    "spn": "Service principal",
    "blueprint": "Agent ID blueprint",
    "agent": "Agent identity",
}
# Only these kinds have the property that a rule looks at.
_WITH_CREDENTIALS = ("app", "spn", "blueprint")
_WITH_FEDERATION = ("app", "blueprint")
_WITH_SPONSOR = ("blueprint", "agent")


def _credential_text(c: Credential) -> str:
    kind = "client secret" if c.kind == "secret" else "certificate"
    return f"{kind} {c.name!r} ({c.end:%Y-%m-%d})"


def _m16(tenant: Tenant) -> list[Finding]:
    now = moment(tenant.timestamp)
    if now is None:
        return []
    result = []
    for o in tenant.directory:
        dated = [(c, c.end) for c in o.credentials or () if c.end is not None]
        expired = [_credential_text(c) for c, end in dated if end <= now]
        soon = [_credential_text(c) for c, end in dated if now < end <= now + EXPIRES_SOON]
        parts = [f"expired: {', '.join(expired)}"] if expired else []
        parts += [f"expires within {EXPIRES_SOON.days} days: {', '.join(soon)}"] if soon else []
        if parts:
            result.append(
                Finding(
                    "M16",
                    "medium",
                    o.name,
                    f"{_OBJECT[o.kind]}; {'; '.join(parts)}.",
                    "Remove what has expired. Replace what is about to expire before the end date, "
                    "preferably with a federation instead of a new secret.",
                )
            )
    return result


def _m17(tenant: Tenant) -> list[Finding]:
    """A federation goes on an app registration of this tenant, not on a bare service principal."""
    now = moment(tenant.timestamp)
    result = []
    for o in tenant.directory:
        if o.kind not in _WITH_FEDERATION:
            continue
        holder = Identity(o.name, o.client_id, o.principal_id, "", "", "app", (), o.assignments)
        for c in o.credentials or ():
            if c.kind != "secret" or c.start is None or c.end is None or now is None:
                continue
            if c.end <= now or c.end - c.start < LONG_LIVED:
                continue
            second = (
                f" The app already has {o.federations} federation(s): this is a second way in."
                if o.federations
                else ""
            )
            result.append(
                Finding(
                    "M17",
                    _severity(tenant, holder),
                    o.name,
                    f"{_OBJECT[o.kind]} with {_credential_text(c)}, valid for "
                    f"{(c.end - c.start).days} days: whoever has the secret signs in as this app, "
                    f"without a run or a review.{second}",
                    "Replace the secret with a federation and remove it. Without an OIDC issuer on "
                    "the platform: a certificate, or a secret of less than 12 months.",
                )
            )
    return result


def _needs_owner(tenant: Tenant) -> list[DirectoryObject]:
    """App registrations, plus service principals whose registration is in another tenant."""
    registered = {o.client_id for o in tenant.directory if o.kind == "app"}
    return [
        o
        for o in tenant.directory
        if o.kind == "app" or (o.kind == "spn" and o.client_id not in registered)
    ]


def _m18(tenant: Tenant) -> list[Finding]:
    return [
        Finding(
            "M18",
            "medium",
            o.name,
            f"{_OBJECT[o.kind]} without an owner: nobody answers for its credentials and rights.",
            "Assign two owners from the responsible team, or remove the app if nobody uses it.",
        )
        for o in _needs_owner(tenant)
        if o.owners == 0
    ]


def _m19(tenant: Tenant) -> list[Finding]:
    return [
        Finding(
            "M19",
            "high",
            o.name,
            f"{_OBJECT[o.kind]} without a sponsor: no person or group answers for what it does.",
            "Assign a sponsor, and disable the agent until there is one.",
        )
        for o in tenant.directory
        if o.kind in _WITH_SPONSOR and o.sponsors == 0
    ]


def unverifiable(tenant: Tenant) -> dict[str, list[str]]:
    """Per rule the directory objects that it could not judge, because something was not readable.

    M16 speaks for M17 too: both need the start and end date of every credential.
    """
    dated = moment(tenant.timestamp) is not None
    unknown = {
        "M16": [
            o.name
            for o in tenant.directory
            if o.kind in _WITH_CREDENTIALS
            and (
                o.credentials is None
                or any(not dated or c.start is None or c.end is None for c in o.credentials)
            )
        ],
        "M18": [o.name for o in _needs_owner(tenant) if o.owners is None],
        "M19": [o.name for o in tenant.directory if o.kind in _WITH_SPONSOR and o.sponsors is None],
    }
    return {rule: names for rule, names in unknown.items() if names}


_UNREADABLE = {
    "M16": "The credentials (or their dates)",
    "M18": "The owners",
    "M19": "The sponsors",
}


def _not_verified(tenant: Tenant) -> list[Finding]:
    """One finding per rule for everything it could not judge: unknown is not safe."""
    return [
        Finding(
            rule,
            "medium",
            f"{len(names)} object(s)",
            f"{_UNREADABLE[rule]} could not be read (unverifiable): {', '.join(sorted(names))}.",
            "Check these by hand; DESIGN.md lists the read permission per source.",
        )
        for rule, names in unverifiable(tenant).items()
    ]


def check(tenant: Tenant) -> list[Finding]:
    """Run all rules and sort by severity, rule and entity."""
    all_paths = federation.paths(tenant)
    rules: list[Callable[[], list[Finding]]] = [
        lambda: _route_findings(tenant, all_paths),
        lambda: _dormant(tenant, all_paths),
        lambda: _m04(tenant),
        lambda: _assignment_rules(tenant),
        lambda: _m08(tenant),
        lambda: _m09(tenant, all_paths),
        lambda: _m10(tenant),
        lambda: _m11(tenant),
        lambda: _m12(tenant),
        lambda: _m13(tenant),
        lambda: _m14(tenant),
        lambda: _m15(tenant),
        lambda: _m16(tenant),
        lambda: _m17(tenant),
        lambda: _m18(tenant),
        lambda: _m19(tenant),
        lambda: _not_verified(tenant),
    ]
    findings = [b for rule in rules for b in rule()]
    return sorted(findings, key=lambda b: (SEVERITY_ORDER[b.severity], b.rule, b.entity))
