"""The gate: checks `terraform show -json` against the policy, before the apply.

The planned end state (`planned_values`) is leading; `resource_changes` only tells what changes and
what becomes known at apply. A value that the gate cannot see (`after_unknown`) and that cannot be
traced through a reference in `configuration` to a resource in the plan is a refusal: what cannot
be checked never passes silently.

Covers `azurerm_federated_identity_credential`, federations through `azapi_resource`,
`azurerm_role_assignment` and `azurerm_user_assigned_identity`. The tuple check (P07) is the same
as the one in the Azure Policy; the Policy also works outside Terraform, the gate does not.
"""

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from authorization import abac, roles
from authorization.central_policy import CentralPolicy
from authorization.model import Tenant, within

FIC_AZAPI = "microsoft.managedidentity/userassignedidentities/federatedidentitycredentials"
_IDENTITY = "azurerm_user_assigned_identity"
_FIC = "azurerm_federated_identity_credential"
_ROLE = "azurerm_role_assignment"
_PARENT = ("user_assigned_identity_id", "parent_id")


@dataclass(frozen=True)
class Verdict:
    """A refusal (blocks the apply) or a warning."""

    kind: str
    rule: str
    address: str
    explanation: str


@dataclass(frozen=True)
class Resource:
    """One resource in the planned end state."""

    address: str
    type: str
    values: dict[str, Any]
    unknown: dict[str, Any] = field(default_factory=dict)
    references: dict[str, list[str]] = field(default_factory=dict)
    changed: bool = False

    def unknown_field(self, name: str) -> bool:
        """Does this attribute only become known at apply?"""
        return bool(self.unknown.get(name))


def _refuse(rule: str, address: str, explanation: str) -> Verdict:
    return Verdict("refusal", rule, address, explanation)


def _modules(module: dict[str, Any]) -> Iterator[dict[str, Any]]:
    yield module
    for child in module.get("child_modules", []):
        yield from _modules(child)


def _references(plan: dict[str, Any]) -> dict[str, dict[str, list[str]]]:
    """Per resource address: per attribute the references in the configuration (also in modules)."""
    result: dict[str, dict[str, list[str]]] = {}

    def walk(module: dict[str, Any], prefix: str) -> None:
        for res in module.get("resources", []):
            result[prefix + res["address"]] = {
                name: [prefix + r for r in e.get("references", [])]
                for name, e in res.get("expressions", {}).items()
                if isinstance(e, dict)
            }
        for name, call in module.get("module_calls", {}).items():
            walk(call.get("module", {}), f"{prefix}module.{name}.")

    walk(plan.get("configuration", {}).get("root_module", {}), "")
    return result


def resources(plan: dict[str, Any]) -> dict[str, Resource]:
    """All resources in the end state, with what is unknown and what changes."""
    changes = {rc["address"]: rc["change"] for rc in plan.get("resource_changes", [])}
    references = _references(plan)
    result = {}
    for module in _modules(plan.get("planned_values", {}).get("root_module", {})):
        for res in module.get("resources", []):
            if res.get("mode", "managed") != "managed":
                continue
            address = res["address"]
            change = changes.get(address, {})
            # A resource in a count/for_each has no index in `configuration`.
            config = address.split("[", 1)[0]
            result[address] = Resource(
                address,
                res["type"],
                res.get("values") or {},
                change.get("after_unknown") or {},
                references.get(config, {}),
                bool(set(change.get("actions", [])) & {"create", "update"}),
            )
    return result


def _rg_name(resource_id: str) -> tuple[str, str]:
    """(resource group, name) from an identity ID, in lower case."""
    parts = resource_id.split("/")
    return parts[4].lower(), parts[-1].lower()


@dataclass(frozen=True)
class _Fic:
    address: str
    parent: tuple[str, str] | None
    parent_id: str | None
    issuer: object
    subject: object
    audiences: object
    expression: object
    unknown: tuple[str, ...]


def _fic(res: Resource) -> _Fic:
    if res.type == _FIC:
        props, unknown_props = res.values, res.unknown
        audiences = res.values.get("audience")
    else:
        props = (res.values.get("body") or {}).get("properties") or {}
        body_unknown = res.unknown.get("body")
        unknown_props = (
            {"issuer": True, "subject": True, "audience": True}
            if body_unknown is True
            else ((body_unknown or {}).get("properties") or {})
        )
        audiences = props.get("audiences")
    unknown = [n for n in ("issuer", "subject") if unknown_props.get(n)]
    if unknown_props.get("audience") or unknown_props.get("audiences"):
        unknown.append("audience")
    parent_id = next((res.values[p] for p in _PARENT if res.values.get(p)), None)
    parent = _rg_name(parent_id) if parent_id else None
    # A reference in the configuration does not prove the value: `replace(x.id, …)` or
    # `try(x.id, "<other>")` also refers to exactly one identity. So unknown is unknown.
    if parent is None:
        unknown.append("parent-identity")
    return _Fic(
        res.address,
        parent,
        parent_id,
        props.get("issuer"),
        props.get("subject"),
        audiences,
        (props.get("claimsMatchingExpression") or {}).get("value"),
        tuple(unknown),
    )


def _fic_verdicts(policy: CentralPolicy, f: _Fic) -> list[Verdict]:
    if f.expression:
        return [_refuse("P01", f.address, "Flexible federation (claimsMatchingExpression).")]
    if f.unknown == ("parent-identity",) and not any(
        (rule.issuer, rule.subject) == (f.issuer, f.subject) for rule in policy.federations()
    ):
        # Whichever identity it becomes: this subject is in the policy for none of them.
        return _not_in_policy(f)
    if f.unknown:
        return [_refuse("E2", f.address, f"Known only at apply: {', '.join(f.unknown)}.")]
    for rule in policy.federations():
        same = (
            f"{f.parent_id.lower()}|{f.issuer}|{f.subject}" == rule.key
            if f.parent_id
            else (*(f.parent or ("", "")), f.issuer, f.subject)
            == (*_rg_name(rule.identity), rule.issuer, rule.subject)
        )
        if same:
            if f.audiences != [rule.audience]:
                return [_refuse("P07", f.address, f"Audience must be exactly [{rule.audience}].")]
            return []
    return _not_in_policy(f)


def _not_in_policy(f: _Fic) -> list[Verdict]:
    who = "/".join(f.parent) if f.parent else "an identity that becomes known only at apply,"
    return [
        _refuse(
            "P07",
            f.address,
            f"Federation {f.subject!r} of {f.issuer!r} on {who} is not in the policy.",
        )
    ]


def _registered(policy: CentralPolicy) -> dict[str, str]:
    """Identity name → expected resource group (lower case)."""
    rg = _rg_name(policy.identity_id("x"))[0]
    names = {r.identity.name.lower(): rg for r in policy.registrations}
    names |= {le.identity.name.lower(): rg for le in policy.read}
    names[policy.broker_identity.lower()] = _rg_name(policy.broker_id())[0]
    return names


def _p06(policy: CentralPolicy, res: Resource) -> list[Verdict]:
    name = str(res.values.get("name", "")).lower()
    expected = _registered(policy).get(name)
    rg = str(res.values.get("resource_group_name", "")).lower()
    if expected is None or rg == expected:
        return []
    return [
        _refuse(
            "P06",
            res.address,
            f"Registered identity {name} belongs in {expected}, not in {rg}; in a "
            "deploy scope a lease can attach or change it.",
        )
    ]


@dataclass(frozen=True)
class _Assignee:
    """Who receives a role assignment, as far as it can be traced."""

    principal: str
    name: str | None
    environment: str | None


def _known(policy: CentralPolicy, tenant: Tenant | None) -> dict[str, tuple[str, str]]:
    """Principal ID → (name, environment); the policy takes precedence over the tenant snapshot."""
    known = {
        i.principal_id.lower(): (i.name, i.environment)
        for i in (tenant.identities if tenant else ())
    }
    known[policy.broker_principal.lower()] = (policy.broker_identity, "platform")
    known |= {le.identity.principal_id.lower(): (le.identity.name, "read") for le in policy.read}
    known |= {
        r.identity.principal_id.lower(): (r.identity.name, r.environment)
        for r in policy.registrations
    }
    return known


def _assignee(policy: CentralPolicy, res: Resource, tenant: Tenant | None) -> _Assignee | None:
    principal = res.values.get("principal_id")
    if principal is None:
        return None
    name, environment = _known(policy, tenant).get(str(principal).lower(), (None, None))
    return _Assignee(str(principal).lower(), name, environment)


def _is_broker(policy: CentralPolicy, who: _Assignee) -> bool:
    """Is this the broker itself, by principal ID?"""
    return who.principal == policy.broker_principal.lower()


def _p03(
    policy: CentralPolicy, res: Resource, who: _Assignee, definition: roles.Definition, scope: str
) -> list[Verdict]:
    if definition.id.lower() in {policy.catalog.id(r).lower() for r in policy.forbidden_roles}:
        return [_refuse("P03", res.address, f"Standing role {definition.name} is forbidden.")]
    if not roles.owner_equivalent(definition):
        return []
    reason = _p03_condition(policy, who, definition, res.values.get("condition"), scope)
    return [_refuse("P03", res.address, reason)] if reason else []


def _p03_condition(
    policy: CentralPolicy,
    who: _Assignee,
    definition: roles.Definition,
    condition: str | None,
    scope: str,
) -> str | None:
    """Why an Owner-equivalent assignment with this condition is not allowed, or None."""
    if not condition or abac.recognize(condition) is None:
        return f"{definition.name} is Owner-equivalent without a recognized broker condition."
    if not roles.only_manages_assignments(definition):
        return (
            f"{definition.name} gives more Owner-equivalent actions than role assignments; a "
            "condition does not limit those."
        )
    if not _is_broker(policy, who):
        return (
            f"Only the broker ({policy.broker_identity}) may carry a broker condition; "
            f"{who.name or who.principal} would bypass the register and approval when handing out "
            "roles."
        )
    expected = {t.scope.lower(): t.condition for t in policy.broker_assignments()}
    if expected.get(scope.lower()) != condition:
        return "Broker condition differs from the policy."
    return None


def _p08(
    policy: CentralPolicy, res: Resource, who: _Assignee, role_id: str, scope: str
) -> list[Verdict]:
    name = (who.name or "").lower()
    p = (who.principal or "").lower()
    if any(
        name == r.identity.name.lower() or p == r.identity.principal_id.lower()
        for r in policy.registrations
    ):
        return [
            _refuse(
                "P08",
                res.address,
                f"Work identity {who.name or p} gets a standing role; only the broker gives "
                "it rights, per approved job.",
            )
        ]
    for le in policy.read:
        if name == le.identity.name.lower() or p == le.identity.principal_id.lower():
            allowed = {(policy.catalog.id(r).lower(), s.lower()) for r, s in le.roles}
            if (role_id.lower(), scope.lower()) not in allowed:
                return [
                    _refuse(
                        "P08",
                        res.address,
                        f"Read identity {le.identity.name}: role or scope is not in the policy.",
                    )
                ]
    return []


def _role_unknown(res: Resource, who: _Assignee | None) -> list[str]:
    unknown = [n for n in ("scope", "condition") if res.unknown_field(n)]
    if res.unknown_field("role_definition_id") and not res.values.get("role_definition_name"):
        unknown.append("role_definition")
    if who is None:
        unknown.append("principal")
    return unknown


def _role_verdicts(policy: CentralPolicy, res: Resource, tenant: Tenant | None) -> list[Verdict]:
    who = _assignee(policy, res, tenant)
    unknown = _role_unknown(res, who)
    if unknown or who is None:
        return [_refuse("E2", res.address, f"Known only at apply: {', '.join(unknown)}.")]
    role = res.values.get("role_definition_name") or res.values.get("role_definition_id") or ""
    try:
        definition = policy.catalog.find(role)
    except KeyError:
        definition = roles.Definition(f"{role} (unknown)", role, ("*",))
    scope = str(res.values.get("scope", ""))
    result = _p03(policy, res, who, definition, scope)
    if definition.name in policy.only_with_condition and not res.values.get("condition"):
        result.append(_refuse("P04", res.address, f"{definition.name} only with a condition."))
    on_prod = any(within(scope, p) for p in policy.production)
    if who.environment is None and not roles.read_only(definition):
        result.append(_refuse("E3", res.address, f"Identity {who.principal} cannot be classified."))
    elif on_prod and who.environment not in (None, "production", "platform", "read"):
        result.append(
            _refuse(
                "P05",
                res.address,
                f"Identity ({who.environment}) gets {definition.name} on production.",
            )
        )
    result += _p08(policy, res, who, definition.id, scope)
    if not res.values.get("principal_type"):
        result.append(
            Verdict(
                "warning", "W01", res.address, "principal_type is missing; set ServicePrincipal."
            )
        )
    return result


def _is_fic(res: Resource) -> bool:
    return res.type == _FIC or (
        res.type == "azapi_resource"
        and str(res.values.get("type", "")).lower().startswith(FIC_AZAPI)
    )


def check(
    policy: CentralPolicy, plan: dict[str, Any], tenant: Tenant | None = None
) -> list[Verdict]:
    """Check a plan; every refusal must be resolved before the apply may run.

    Args:
        policy: the central policy.
        plan: the output of `terraform show -json`.
        tenant: optional tenant snapshot to classify existing principals (E4).
    """
    all_items = resources(plan)
    result: list[Verdict] = []
    if tenant is not None:
        result.append(
            Verdict(
                "warning",
                "W02",
                "tenant",
                f"Tenant snapshot of {tenant.timestamp or 'unknown time'}; a snapshot "
                "does not prove the current protection.",
            )
        )
    for res in all_items.values():
        if not res.changed:
            continue
        if _is_fic(res):
            result += _fic_verdicts(policy, _fic(res))
        elif res.type == _ROLE:
            result += _role_verdicts(policy, res, tenant)
        elif res.type == _IDENTITY:
            result += _p06(policy, res)
    return result
