"""The tenant snapshot: identities, their federations and roles, repos, environments, attachments.

A tenant snapshot is a directory with `tenant.yaml` and per repo the workflow files under
`workflows/<repo>/`. `authorization collect` creates such a directory from a real tenant; the demo
uses the fictional snapshot of Lindevoort in `examples/lindevoort`. Unknown (`None`) and off
(`False`) are different: what has not been checked never counts as safe.
"""

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from authorization import roles

AUDIENCE_ENTRA = "api://AzureADTokenExchange"
# Deployment branch policy `protected_branches`: every branch that matches a protection rule,
# also a new one under a wildcard rule. It cannot be enumerated, so every branch counts as allowed.
PROTECTED_BRANCHES = "<protected branches>"


class TenantError(ValueError):
    """The tenant snapshot is incomplete or invalid."""


@dataclass(frozen=True)
class Federation:
    """A federated identity credential: fixed subject or flexible expression."""

    name: str
    issuer: str
    subject: str | None = None
    expression: str | None = None
    audiences: tuple[str, ...] = (AUDIENCE_ENTRA,)


@dataclass(frozen=True)
class Assignment:
    """A standing role assignment on a scope."""

    role: str
    scope: str
    condition: str | None = None


@dataclass(frozen=True)
class Identity:
    """A user-assigned identity (umi), service principal (spn), app or system-assigned identity."""

    name: str
    client_id: str
    principal_id: str
    team: str
    environment: str
    kind: str = "umi"
    federations: tuple[Federation, ...] = ()
    assignments: tuple[Assignment, ...] = ()
    # Full Azure resource ID (only for a umi); empty if it was not collected.
    id: str = ""


@dataclass(frozen=True)
class Credential:
    """A client secret (`secret`) or certificate: metadata only, never the value or a part of it."""

    kind: str
    name: str
    start: datetime | None = None
    end: datetime | None = None


@dataclass(frozen=True)
class DirectoryObject:
    """An app registration (app), service principal (spn), Agent ID blueprint or agent identity.

    `None` means: could not be read. Of owners and sponsors only the number counts, so the
    snapshot does not hold their names.
    """

    name: str
    kind: str
    client_id: str = ""
    principal_id: str = ""
    credentials: tuple[Credential, ...] | None = None
    owners: int | None = None
    sponsors: int | None = None
    federations: int | None = None
    assignments: tuple[Assignment, ...] = ()


@dataclass(frozen=True)
class Environment:
    """A GitHub environment.

    `reviewers` are the logins that may approve (teams already expanded). Empty `branches` means:
    every branch, also a PR ref. GitHub turns `can_admins_bypass` on by default.
    """

    name: str
    reviewers: tuple[str, ...] = ()
    branches: tuple[str, ...] = ()
    prevent_self_review: bool = False
    admins_bypass: bool = True


@dataclass(frozen=True)
class Repo:
    """A GitHub repository with the settings that decide who can obtain a token."""

    name: str
    id: int
    team: str
    default_branch: str = "main"
    reviews_on_default: int = 0
    environments: tuple[Environment, ...] = ()
    writers: tuple[str, ...] = ()
    admins: tuple[str, ...] = ()
    variables: dict[str, str] = field(default_factory=dict)
    workflows: dict[str, str] = field(default_factory=dict)
    immutable: bool = False
    # `include_claim_keys` of the OIDC customization; None = default subject.
    template: tuple[str, ...] | None = None
    # False if fetching the workflows failed (no access, outage).
    workflows_complete: bool = True

    def environment(self, name: str) -> Environment | None:
        """Find an environment by name."""
        return next((o for o in self.environments if o.name == name), None)


@dataclass(frozen=True)
class Scope:
    """An Azure scope (subscription or resource group) with its environment."""

    path: str
    name: str
    environment: str


@dataclass(frozen=True)
class Attachment:
    """A compute resource (Container App, VM, Function) that runs as an identity.

    `assignments` are the roles of a principal that is not a known identity (a system-assigned
    identity); for a known identity they are listed there.
    """

    resource: str
    principal_id: str
    assignments: tuple[Assignment, ...] = ()


@dataclass(frozen=True)
class Organization:
    """GitHub organization settings; `None` means not checked."""

    members_create_repos: bool | None = None
    default_repo_permission: str | None = None
    immutable: bool | None = None


@dataclass(frozen=True)
class Coverage:
    """What the snapshot does and does not cover; the report puts this next to the headline."""

    apps: bool = False
    agents: bool = False
    repos_complete: bool = True
    attachments: bool = False
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class Tenant:
    """The complete snapshot on which the rules run."""

    name: str
    organization: str
    owner_id: int
    scopes: tuple[Scope, ...]
    identities: tuple[Identity, ...]
    repos: tuple[Repo, ...]
    attachments: tuple[Attachment, ...] = ()
    directory: tuple[DirectoryObject, ...] = ()
    org: Organization = Organization()
    coverage: Coverage = Coverage()
    catalog: roles.Catalog = roles.DEFAULT
    timestamp: str | None = None
    # Principal IDs (lower case) of the broker; only that one may carry a broker condition.
    brokers: frozenset[str] = frozenset()

    def scope(self, path: str) -> Scope | None:
        """The scope with the longest prefix of `path` (a resource inherits from its RG)."""
        candidates = [s for s in self.scopes if within(path, s.path)]
        if not candidates:
            return None
        return max(candidates, key=lambda s: len(s.path))

    def identity(self, name: str) -> Identity:
        """Find an identity by name."""
        for identity in self.identities:
            if identity.name == name:
                return identity
        raise TenantError(f"Identity {name!r} is not in the tenant snapshot")

    def repo(self, name: str) -> Repo | None:
        """Find a repo by name (org/repo), case-insensitive like GitHub."""
        return next((r for r in self.repos if r.name.lower() == name.lower()), None)

    def definition(self, role: str) -> roles.Definition:
        """The role definition; an unknown role counts as `*` (not classified is unsafe)."""
        try:
            return self.catalog.find(role)
        except KeyError:
            return roles.Definition(f"{role} (unknown)", role, ("*",))


_SEGMENT = r"/(?!\.\.?(?:/|$))[A-Za-z0-9._()-]+"
_SCOPE = re.compile(
    rf"/subscriptions/[0-9a-fA-F-]{{36}}(?:/resourceGroups{_SEGMENT})?"
    rf"(?:/providers/[A-Za-z0-9.]+{_SEGMENT}{_SEGMENT}(?:{_SEGMENT}{_SEGMENT})*)?"
)


def canonical(scope: str) -> bool:
    """Is `scope` a canonical ARM resource ID, without `..`, query or RBAC resource?

    A prefix check with `within` relies on the path pointing at itself; `..` or a query would end
    up somewhere else after normalization.
    """
    return bool(_SCOPE.fullmatch(scope)) and (
        "/providers/microsoft.authorization/" not in scope.lower()
    )


def within(path: str, scope: str) -> bool:
    """Does `path` fall within `scope`? Compares path segments, case-insensitive."""
    path_l, scope_l = path.lower().rstrip("/"), scope.lower().rstrip("/")
    return path_l == scope_l or path_l.startswith(scope_l + "/")


def _federation(d: dict[str, Any]) -> Federation:
    return Federation(
        d["name"],
        d["issuer"],
        d.get("subject"),
        d.get("expression"),
        tuple(d.get("audiences", [AUDIENCE_ENTRA])),
    )


def _identity(d: dict[str, Any]) -> Identity:
    return Identity(
        name=d["name"],
        client_id=d["client_id"],
        principal_id=d["principal_id"],
        team=d["team"],
        environment=d["environment"],
        kind=d.get("kind", "umi"),
        federations=tuple(_federation(f) for f in d.get("federations", [])),
        assignments=_assignments(d),
        id=d.get("id", ""),
    )


def _assignments(d: dict[str, Any]) -> tuple[Assignment, ...]:
    return tuple(
        Assignment(t["role"], t["scope"], t.get("condition")) for t in d.get("assignments", [])
    )


def moment(value: object) -> datetime | None:
    """An ISO time from YAML or Graph; without a zone it counts as UTC."""
    if value is None:
        return None
    time = datetime.fromisoformat(str(value))
    return time if time.tzinfo else time.replace(tzinfo=UTC)


def _credential(c: dict[str, Any]) -> Credential:
    return Credential(c["kind"], c["name"], moment(c.get("start")), moment(c.get("end")))


def _directory_object(d: dict[str, Any]) -> DirectoryObject:
    credentials = d.get("credentials")
    return DirectoryObject(
        name=d["name"],
        kind=d["kind"],
        client_id=d.get("client_id", ""),
        principal_id=d.get("principal_id", ""),
        credentials=None if credentials is None else tuple(_credential(c) for c in credentials),
        owners=d.get("owners"),
        sponsors=d.get("sponsors"),
        federations=d.get("federations"),
        assignments=_assignments(d),
    )


def _environment(o: dict[str, Any]) -> Environment:
    return Environment(
        name=o["name"],
        reviewers=tuple(o.get("reviewers", [])),
        branches=tuple(o.get("branches", [])),
        prevent_self_review=bool(o.get("prevent_self_review", False)),
        admins_bypass=bool(o.get("admins_bypass", True)),
    )


def _repo(d: dict[str, Any], workflow_directory: Path) -> Repo:
    workflows = {}
    repo_directory = workflow_directory / d["name"].split("/", 1)[1]
    if repo_directory.is_dir():
        for file in sorted(repo_directory.glob("*.y*ml")):
            workflows[f".github/workflows/{file.name}"] = file.read_text(encoding="utf-8")
    template = d.get("template")
    return Repo(
        name=d["name"],
        id=int(d["id"]),
        team=d["team"],
        default_branch=d.get("default_branch", "main"),
        reviews_on_default=int(d.get("reviews_on_default", 0)),
        environments=tuple(_environment(o) for o in d.get("environments", [])),
        writers=tuple(d.get("writers", [])),
        admins=tuple(d.get("admins", [])),
        variables=dict(d.get("variables", {})),
        workflows=workflows,
        immutable=bool(d.get("immutable", False)),
        template=tuple(template) if template is not None else None,
        workflows_complete=bool(d.get("workflows_complete", True)),
    )


def _tenant(d: dict[str, Any], directory: Path) -> Tenant:
    gh = d["github"]
    org = gh.get("settings", {})
    coverage = d.get("coverage", {})
    return Tenant(
        name=d["name"],
        organization=gh["organization"],
        owner_id=int(gh["owner_id"]),
        scopes=tuple(Scope(s["path"], s["name"], s["environment"]) for s in d["scopes"]),
        identities=tuple(_identity(i) for i in d["identities"]),
        repos=tuple(_repo(r, directory / "workflows") for r in gh["repos"]),
        attachments=tuple(
            Attachment(k["resource"], k["principal_id"], _assignments(k))
            for k in d.get("attachments", [])
        ),
        directory=tuple(_directory_object(o) for o in d.get("directory", [])),
        brokers=frozenset(str(m).lower() for m in d.get("brokers", [])),
        org=Organization(
            org.get("members_create_repos"),
            org.get("default_repo_permission"),
            org.get("immutable"),
        ),
        coverage=Coverage(
            apps=bool(coverage.get("apps", False)),
            agents=bool(coverage.get("agents", False)),
            repos_complete=bool(coverage.get("repos_complete", True)),
            attachments="attachments" in d,
            notes=tuple(coverage.get("notes", [])),
        ),
        catalog=roles.DEFAULT.extended(roles.definition(r) for r in d.get("roles", [])),
        timestamp=d.get("timestamp"),
    )


def load(directory: Path) -> Tenant:
    """Load a tenant snapshot from a directory with `tenant.yaml` and `workflows/`.

    Raises:
        TenantError: if `tenant.yaml` is missing or lacks a required field.
    """
    file = directory / "tenant.yaml"
    if not file.is_file():
        raise TenantError(f"No tenant.yaml in {directory}; create one with `authorization collect`")
    d = yaml.safe_load(file.read_text(encoding="utf-8"))
    try:
        return _tenant(d, directory)
    except KeyError as error:
        raise TenantError(f"Required field {error} is missing in {file}") from error
