"""The ABAC conditions on the broker's RBAC Administrator assignments (constrained delegation).

Source: Microsoft Learn, "Examples to delegate Azure role assignment management with conditions"
(examples "Constrain roles and specific principals"). The condition sits on the broker's own role
assignment; Azure enforces it, independent of the broker's code. The broker has one assignment per
scope. Per group, the condition ties a set of roles to exactly the principals that may receive
those roles, so that the effective pairs (principal, role) equal the policy.
Writing checks the new assignment (@Request), deleting checks the existing one (@Resource).
Retired registrations appear only in the delete part, until their last lease is gone.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass

_ACTION = "Microsoft.Authorization/roleAssignments/{action}"
_CLAUSE = (
    "(@{source}[Microsoft.Authorization/roleAssignments:RoleDefinitionId] "
    "ForAnyOfAnyValues:GuidEquals {{{roles}}} "
    "AND @{source}[Microsoft.Authorization/roleAssignments:PrincipalId] "
    "ForAnyOfAnyValues:GuidEquals {{{principals}}} "
    "AND @{source}[Microsoft.Authorization/roleAssignments:PrincipalType] "
    "ForAnyOfAnyValues:StringEqualsIgnoreCase {{'ServicePrincipal'}})"
)
_CLAUSE_PATTERN = re.compile(
    r"\(@(?P<source>Request|Resource)\[Microsoft\.Authorization/roleAssignments:RoleDefinitionId\] "
    r"ForAnyOfAnyValues:GuidEquals \{(?P<roles>[0-9a-fA-F, -]+)\} "
    r"AND @(?P=source)\[Microsoft\.Authorization/roleAssignments:PrincipalId\] "
    r"ForAnyOfAnyValues:GuidEquals \{(?P<principals>[0-9a-fA-F, -]+)\} "
)
# Microsoft Learn, Azure RBAC limits: a condition is at most 8 KB.
MAX_LENGTH = 8192
_SOURCE = {"write": "Request", "delete": "Resource"}


@dataclass(frozen=True)
class Group:
    """These roles may be given to (or removed from) exactly these principals."""

    roles: tuple[str, ...]
    principals: tuple[str, ...]


@dataclass(frozen=True)
class Delegation:
    """What a condition allows: groups for writing and groups for deleting."""

    write: tuple[Group, ...]
    delete: tuple[Group, ...]


def group_pairs(pairs: Iterable[tuple[str, str]]) -> tuple[Group, ...]:
    """Bundle (principal, role) pairs into groups with the same set of roles, in a fixed order."""
    per_principal: dict[str, set[str]] = {}
    for principal, role in pairs:
        per_principal.setdefault(principal.lower(), set()).add(role.lower())
    per_set: dict[tuple[str, ...], list[str]] = {}
    for principal, roles in per_principal.items():
        per_set.setdefault(tuple(sorted(roles)), []).append(principal)
    return tuple(Group(r, tuple(sorted(p))) for r, p in sorted(per_set.items()))


def _part(action: str, groups: tuple[Group, ...]) -> str:
    match = f"(!(ActionMatches{{'{_ACTION.format(action=action)}'}}))"
    if not groups:
        return match
    clauses = " OR ".join(
        _CLAUSE.format(
            source=_SOURCE[action], roles=", ".join(g.roles), principals=", ".join(g.principals)
        )
        for g in groups
    )
    return f"({match} OR ({clauses}))"


def condition(delegation: Delegation) -> str:
    """The condition (version 2.0) for one broker assignment.

    Equal to `local.condition` in terraform/broker.tf; tests/test_terraform.py guards that.

    Raises:
        ValueError: if the condition allows nothing or is longer than Azure accepts.
    """
    if not delegation.delete:
        raise ValueError(
            "A broker assignment without the right to delete cannot clean up its leases; "
            "every scope in the policy belongs to a registration or a retired registration."
        )
    text = f"{_part('write', delegation.write)} AND {_part('delete', delegation.delete)}"
    if len(text.encode()) > MAX_LENGTH:
        raise ValueError(
            f"Condition is {len(text.encode())} bytes, Azure allows {MAX_LENGTH}; "
            "spread the registrations over more scopes or bundle sets of roles."
        )
    return text


def _guids(text: str) -> tuple[str, ...]:
    return tuple(g.strip() for g in text.split(","))


def recognize(text: str) -> Delegation | None:
    """Recognize a condition as exactly the form that `condition` produces; otherwise None.

    Only an exact match counts: the text is parsed, rebuilt and must then be literally equal.
    A condition that merely looks like it may limit nothing.
    """
    groups: dict[str, list[Group]] = {"Request": [], "Resource": []}
    for match in _CLAUSE_PATTERN.finditer(text):
        group = Group(_guids(match["roles"]), _guids(match["principals"]))
        groups[match["source"]].append(group)
    delegation = Delegation(tuple(groups["Request"]), tuple(groups["Resource"]))
    try:
        return delegation if condition(delegation) == text else None
    except ValueError:
        return None


def allowed(delegation: Delegation, action: str, role: str, principal: str, kind: str) -> bool:
    """Does the condition allow this role assignment (`action` is write or delete)?"""
    groups = delegation.write if action == "write" else delegation.delete
    role_l, principal_l = role.lower(), principal.lower()
    return kind.lower() == "serviceprincipal" and any(
        role_l in {r.lower() for r in g.roles} and principal_l in {p.lower() for p in g.principals}
        for g in groups
    )


def pairs(groups: tuple[Group, ...]) -> frozenset[tuple[str, str]]:
    """All (principal, role) pairs these groups allow, in lower case."""
    return frozenset((p.lower(), r.lower()) for g in groups for p in g.principals for r in g.roles)
