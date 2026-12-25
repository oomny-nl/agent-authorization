"""The central policy: one YAML file that the platform team and security manage together.

The policy does not live in the teams' repos. A team requests rights in `.github/access.yaml`;
the policy decides per repo and environment which identity goes with it, on which scopes and with
which roles. The policy also yields the allowed federations (Azure Policy parameter) and the
broker's own role assignments with their ABAC conditions. So there is one source of truth.
"""

import hashlib
import re
from collections import defaultdict
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import yaml

from authorization import abac, roles
from authorization.github import CENTRAL_TEMPLATE, ISSUER
from authorization.model import AUDIENCE_ENTRA, canonical, within

_IDENTITY = "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/"
_ENVIRONMENT_NAME = re.compile(r"[a-z0-9-]+")


class PolicyError(ValueError):
    """The policy is invalid."""


@dataclass(frozen=True)
class WorkIdentity:
    """An identity without standing rights on work scopes."""

    name: str
    principal_id: str
    client_id: str


@dataclass(frozen=True)
class Registration:
    """What one repo in one environment may request from the broker, and through which identity."""

    repo: str
    repository_id: str
    environment: str
    default_branch: str
    identity: WorkIdentity
    scopes: tuple[str, ...]
    roles: frozenset[str]


@dataclass(frozen=True)
class ReadRegistration:
    """A standing read identity for `plan.yml` in pull requests (remediation group B)."""

    repo: str
    repository_id: str
    identity: WorkIdentity
    roles: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Retired:
    """A registration that is gone but may still have leases: clean up only."""

    scope: str
    principal_id: str
    roles: frozenset[str]


@dataclass(frozen=True)
class FederationRule:
    """One allowed federation: exactly this identity, issuer, subject and audience."""

    identity: str
    issuer: str
    subject: str
    audience: str = AUDIENCE_ENTRA

    @property
    def key(self) -> str:
        """The key that the Azure Policy builds as well.

        Only the resource ID of the identity is case-insensitive (Azure compares resource IDs that
        way); issuer and subject stay exact, the way Entra ID compares them.
        """
        return f"{self.identity.lower()}|{self.issuer}|{self.subject}"


@dataclass(frozen=True)
class BrokerAssignment:
    """One RBAC Administrator assignment of the broker on a scope, with its condition's limits."""

    scope: str
    delegation: abac.Delegation

    @property
    def condition(self) -> str:
        """The ABAC condition of this assignment."""
        return abac.condition(self.delegation)


@dataclass(frozen=True)
class CentralPolicy:
    """The complete policy for the gate, the broker and Azure Policy."""

    organization: str
    owner_id: str
    production: tuple[str, ...]
    identities_rg: str
    broker_rg: str
    deploy_workflow: str
    plan_workflow: str
    catalog: roles.Catalog
    forbidden_roles: frozenset[str]
    only_with_condition: frozenset[str]
    broker_principal: str
    broker_identity: str
    audience: str
    max_duration_minutes: int
    allowed_events: frozenset[str]
    agents: frozenset[str]
    registrations: tuple[Registration, ...]
    read: tuple[ReadRegistration, ...]
    retired: tuple[Retired, ...]
    runtime: tuple[FederationRule, ...] = ()
    issuer: str = ISSUER
    deploy_workflow_shas: frozenset[str] = frozenset()
    require_github_hosted: bool = True
    # sha256 of policy.yaml, for the audit log
    digest: str = ""

    def registration(self, repo: str, environment: str) -> Registration | None:
        """The registration for a repo and environment, or None."""
        return next(
            (r for r in self.registrations if r.repo == repo and r.environment == environment), None
        )

    def identity_id(self, name: str) -> str:
        """The Azure resource ID of a work identity."""
        return f"{self.identities_rg}{_IDENTITY}{name}"

    def broker_id(self) -> str:
        """The Azure resource ID of the broker identity (in its own RG, without federation)."""
        return f"{self.broker_rg}{_IDENTITY}{self.broker_identity}"

    def subject(self, repo: str, repository_id: str, context: str, workflow: str) -> str:
        """The immutable subject with the central template (repo, context, workflow)."""
        org, name = repo.split("/", 1)
        parts = {
            "repo": f"repo:{org}@{self.owner_id}/{name}@{repository_id}",
            "context": context,
            "job_workflow_ref": f"job_workflow_ref:{workflow}",
        }
        return ":".join(parts[s] for s in CENTRAL_TEMPLATE)

    def federations(self) -> tuple[FederationRule, ...]:
        """All allowed federations; Azure Policy denies every other FIC."""
        deploy = tuple(
            FederationRule(
                self.identity_id(r.identity.name),
                self.issuer,
                self.subject(
                    r.repo, r.repository_id, f"environment:{r.environment}", self.deploy_workflow
                ),
            )
            for r in self.registrations
        )
        read = tuple(
            FederationRule(
                self.identity_id(r.identity.name),
                self.issuer,
                self.subject(r.repo, r.repository_id, "pull_request", self.plan_workflow),
            )
            for r in self.read
        )
        return deploy + read + self.runtime

    def broker_assignments(self) -> tuple[BrokerAssignment, ...]:
        """One assignment per scope, with exactly the (principal, role) pairs of that scope.

        Azure allows one assignment per principal, role and scope. Retired registrations keep only
        the right to delete, until their leases are gone.
        """
        writes: dict[str, set[tuple[str, str]]] = defaultdict(set)
        deletes: dict[str, set[tuple[str, str]]] = defaultdict(set)
        keys: dict[str, str] = {}
        for r in self.registrations:
            pairs = {(r.identity.principal_id, self.catalog.id(x)) for x in r.roles}
            for scope in r.scopes:
                s = keys.setdefault(scope.lower(), scope)
                writes[s] |= pairs
                deletes[s] |= pairs
        for u in self.retired:
            s = keys.setdefault(u.scope.lower(), u.scope)
            deletes[s] |= {(u.principal_id, self.catalog.id(x)) for x in u.roles}
        return tuple(
            BrokerAssignment(
                s, abac.Delegation(abac.group_pairs(writes[s]), abac.group_pairs(deletes[s]))
            )
            for s in sorted(deletes, key=str.lower)
        )

    def subscriptions(self) -> tuple[str, ...]:
        """The subscriptions under which the broker can have leases (for cleanup)."""
        scopes = [m.scope for m in self.broker_assignments()]
        return tuple(sorted({"/".join(s.split("/")[:3]) for s in scopes}, key=str.lower))


def _identity(d: dict[str, Any]) -> WorkIdentity:
    return WorkIdentity(d["name"], d["principal_id"], d["client_id"])


def _registration(d: dict[str, Any], default_roles: frozenset[str]) -> Registration:
    return Registration(
        repo=d["repo"],
        repository_id=str(d["repository_id"]),
        environment=d["environment"],
        default_branch=d.get("default_branch", "main"),
        identity=_identity(d["identity"]),
        scopes=tuple(d["scopes"]),
        roles=frozenset(d.get("roles", default_roles)),
    )


def _read(d: dict[str, Any]) -> ReadRegistration:
    return ReadRegistration(
        repo=d["repo"],
        repository_id=str(d["repository_id"]),
        identity=_identity(d["identity"]),
        roles=tuple((r["role"], r["scope"]) for r in d["roles"]),
    )


def _from_yaml(d: dict[str, Any]) -> CentralPolicy:
    m = d["broker"]
    default = frozenset(m["grantable_roles"])
    return CentralPolicy(
        organization=d["github"]["organization"],
        owner_id=str(d["github"]["owner_id"]),
        issuer=d["github"].get("issuer", ISSUER),
        production=tuple(d["production"]),
        identities_rg=d["platform"]["identities_rg"],
        broker_rg=d["platform"]["broker_rg"],
        deploy_workflow=d["platform"]["deploy_workflow"],
        plan_workflow=d["platform"]["plan_workflow"],
        catalog=roles.DEFAULT.extended(roles.definition(r) for r in d.get("roles", [])),
        forbidden_roles=frozenset(d["standing_roles"]["forbidden"]),
        only_with_condition=frozenset(d["standing_roles"].get("only_with_condition", [])),
        broker_principal=m["principal_id"],
        broker_identity=m["identity"],
        audience=m["audience"],
        max_duration_minutes=int(m["max_duration_minutes"]),
        allowed_events=frozenset(m["allowed_events"]),
        agents=frozenset(m.get("agents", [])),
        registrations=tuple(_registration(r, default) for r in m["registrations"]),
        read=tuple(_read(r) for r in d.get("read", [])),
        retired=tuple(
            Retired(u["scope"], u["principal_id"], frozenset(u["roles"]))
            for u in m.get("retired", [])
        ),
        runtime=tuple(
            FederationRule(r["identity"], r["issuer"], r["subject"]) for r in d.get("runtime", [])
        ),
        deploy_workflow_shas=frozenset(m.get("deploy_workflow_shas", [])),
        require_github_hosted=bool(m.get("require_github_hosted", True)),
    )


def _validate_registrations(b: CentralPolicy) -> list[str]:
    errors: list[str] = []
    seen: set[tuple[str, str]] = set()
    for r in b.registrations:
        key = (r.repo, r.environment)
        if key in seen:
            errors.append(f"{r.repo} {r.environment}: duplicate registration")
        seen.add(key)
        if not _ENVIRONMENT_NAME.fullmatch(r.environment):
            errors.append(f"{r.repo} {r.environment}: environment name must be [a-z0-9-] only")
        errors += _validate_roles(b, r)
    return errors


def _validate_read(b: CentralPolicy) -> list[str]:
    errors: list[str] = []
    for le in b.read:
        for role, _ in le.roles:
            if not roles.read_only(b.catalog.find(role)):
                errors.append(f"{le.repo} read: role {role} does more than read")
        errors += _touches_identities(b, f"{le.repo} read", [s for _, s in le.roles])
    return errors


def _validate(b: CentralPolicy, path: Path) -> None:
    """Boundaries that the policy itself must not cross."""
    errors = _validate_registrations(b) + _validate_read(b)
    principals = [r.identity.principal_id for r in b.registrations] + [
        le.identity.principal_id for le in b.read
    ]
    if b.broker_principal in principals:
        errors.append("the broker itself is listed as a work identity in the policy")
    errors += _validate_unique(b)
    scopes = [s for r in b.registrations for s in r.scopes] + [u.scope for u in b.retired]
    scopes += [s for le in b.read for _, s in le.roles]
    errors += [
        f"scope {s!r} is not a canonical ARM resource ID" for s in scopes if not canonical(s)
    ]
    errors += [
        f"federation {f.subject!r}: '|' is the separator used by the Azure Policy"
        for f in b.federations()
        if "|" in f.issuer or "|" in f.subject
    ]
    errors += _validate_runtime(b)
    if errors:
        raise PolicyError(f"Policy {path} is invalid: " + "; ".join(errors))


def _validate_unique(b: CentralPolicy) -> list[str]:
    """One identity per registration, with its own name, principal and client ID.

    Otherwise the token of one repo carries the leases of the other, and the condition mixes their
    pairs; two names for one principal would make the Terraform input and the Policy diverge.
    """
    identities = [r.identity for r in b.registrations] + [le.identity for le in b.read]
    errors = []
    for field in ("name", "principal_id", "client_id"):
        values = [str(getattr(i, field)).lower() for i in identities]
        errors += [
            f"work identity with {field} {w} appears in more than one registration"
            for w in sorted(set(values))
            if values.count(w) > 1
        ]
    return errors


def _validate_runtime(b: CentralPolicy) -> list[str]:
    """A runtime federation (AKS) belongs on its own runtime identity, not on a pipeline identity.

    Otherwise a workload in a cluster can get the token of the deploy, read or broker identity,
    outside every approval.
    """
    names = [r.identity.name for r in b.registrations] + [le.identity.name for le in b.read]
    pipeline = {b.identity_id(n).lower() for n in names} | {b.broker_id().lower()}
    return [
        f"runtime federation {f.subject!r}: {f.identity} is a pipeline identity; "
        "give the workload its own runtime identity"
        for f in b.runtime
        if f.identity.lower() in pipeline
    ]


def _validate_roles(b: CentralPolicy, r: Registration) -> list[str]:
    errors = []
    touches = _touches_identities(b, f"{r.repo} {r.environment}", list(r.scopes))
    for role in r.roles:
        d = b.catalog.find(role)
        names = {role, d.name, d.id}
        if names & (b.forbidden_roles | b.only_with_condition) or roles.owner_equivalent(d):
            errors.append(f"{r.repo} {r.environment}: role {role} is Owner-equivalent")
        if roles.federation_writer(d):
            errors.append(f"{r.repo} {r.environment}: role {role} can write federations")
        if touches and roles.attacher(d):
            errors.append(
                f"{r.repo} {r.environment}: role {role} can attach identities on a scope that "
                "touches an identities RG"
            )
    return errors + touches


def _touches_identities(b: CentralPolicy, who: str, scopes: list[str]) -> list[str]:
    """No lease inside or above an identities RG: there a lease can become an identity."""
    return [
        f"{who}: scope {scope} touches {rg}; only the PIM path manages identities"
        for scope in scopes
        for rg in (b.identities_rg, b.broker_rg)
        if within(scope, rg) or within(rg, scope)
    ]


def load(path: Path) -> CentralPolicy:
    """Load and validate the policy from YAML.

    Raises:
        PolicyError: if a required field is missing or the policy crosses a boundary.
    """
    text = path.read_text(encoding="utf-8")
    d = yaml.safe_load(text)
    try:
        policy = replace(_from_yaml(d), digest=hashlib.sha256(text.encode()).hexdigest())
    except KeyError as error:
        raise PolicyError(f"Required field {error} is missing in {path}") from error
    _validate(policy, path)
    return policy
