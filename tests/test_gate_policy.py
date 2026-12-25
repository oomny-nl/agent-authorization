"""The Terraform gate and the central policy."""

import copy
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from authorization import abac, central_policy, gate, model, roles
from tests.conftest import EXAMPLES, LINDEVOORT

PROD = "/subscriptions/0a1b2c3d-0000-4000-8000-000000000001"
PERMITS_RG = f"{PROD}/resourceGroups/rg-permits"
TEST_PRINCIPAL = "9e7f0b3c-2222-4c8d-8e22-000000000102"


def _plan(name: str) -> dict[str, Any]:
    return json.loads((EXAMPLES / "plans" / f"{name}.json").read_text(encoding="utf-8"))


def _resource(plan: dict[str, Any], address: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """The planned values and the change of one resource, to modify them together."""
    values = next(
        r["values"]
        for r in plan["planned_values"]["root_module"]["resources"]
        if r["address"] == address
    )
    change = next(r["change"] for r in plan["resource_changes"] if r["address"] == address)
    return values, change


def _set(plan: dict[str, Any], address: str, **fields: Any) -> dict[str, Any]:
    plan = copy.deepcopy(plan)
    values, change = _resource(plan, address)
    for field, value in fields.items():
        for target in (values, change["after"]):
            if value is None:
                target.pop(field, None)
            else:
                target[field] = value
    return plan


def _rules(b: central_policy.CentralPolicy, plan: dict[str, Any]) -> list[str]:
    return [u.rule for u in gate.check(b, plan)]


FIC = "azurerm_federated_identity_credential.permits_deploy"
READ = "azurerm_role_assignment.permits_read"


def test_rejected_plan(policy: central_policy.CentralPolicy) -> None:
    verdicts = gate.check(policy, _plan("rejected"))
    assert [(u.kind, u.rule, u.address) for u in verdicts] == [
        ("refusal", "P06", "azurerm_user_assigned_identity.permits_api"),
        ("refusal", "P07", "azurerm_federated_identity_credential.permits_pr"),
        ("refusal", "P01", "azapi_resource.org_federation"),
        ("refusal", "P03", "azurerm_role_assignment.deploy_owner"),
        ("refusal", "P08", "azurerm_role_assignment.deploy_owner"),
        ("refusal", "E2", "azurerm_role_assignment.unknown"),
    ]


def test_approved_plan(policy: central_policy.CentralPolicy) -> None:
    assert gate.check(policy, _plan("approved")) == []


@pytest.mark.parametrize(
    ("fields", "rule"),
    [
        ({"audience": ["api://AzureADTokenExchange", "api://other"]}, "P07"),
        ({"audience": ["API://AzureADTokenExchange"]}, "P07"),
        ({"subject": "repo:Lindevoort@4242001/permits-api@7001:environment:production"}, "P07"),
        ({"issuer": "https://token.actions.githubusercontent.com/"}, "P07"),
    ],
)
def test_federation_only_exactly_as_registered(
    policy: central_policy.CentralPolicy, fields: dict[str, Any], rule: str
) -> None:
    """Entra compares issuer and subject exactly; a capital or slash is a different FIC."""
    assert _rules(policy, _set(_plan("approved"), FIC, **fields)) == [rule]


def test_unknown_subject_is_a_refusal(policy: central_policy.CentralPolicy) -> None:
    plan = _set(_plan("approved"), FIC, subject=None)
    _resource(plan, FIC)[1]["after_unknown"]["subject"] = True
    assert _rules(policy, plan) == ["E2"]


def test_standing_role_for_work_identity(policy: central_policy.CentralPolicy) -> None:
    plan = _set(
        _plan("approved"),
        READ,
        principal_id="9e7f0b3c-2222-4c8d-8e22-000000000103",
        role_definition_name="AcrPush",
    )
    assert _rules(policy, plan) == ["P08"]


def test_read_identity_outside_its_roles(policy: central_policy.CentralPolicy) -> None:
    plan = _set(_plan("approved"), READ, role_definition_name="Contributor")
    assert _rules(policy, plan) == ["P08"]


def test_test_identity_on_production(policy: central_policy.CentralPolicy) -> None:
    plan = _set(_plan("approved"), READ, principal_id=TEST_PRINCIPAL)
    assert _rules(policy, plan) == ["P05", "P08"]


def test_rbac_administrator_only_with_the_broker_condition_of_that_scope(
    policy: central_policy.CentralPolicy,
) -> None:
    broker = {t.scope: t.condition for t in policy.broker_assignments()}
    base = _set(
        _plan("approved"),
        READ,
        role_definition_name="Role Based Access Control Administrator",
        principal_id=policy.broker_principal,
        scope=PERMITS_RG,
    )
    assert _rules(policy, base) == ["P03", "P04"]
    good = _set(base, READ, condition=broker[PERMITS_RG])
    assert _rules(policy, good) == []
    other_scope = broker[f"{PROD}/resourceGroups/rg-cases"]
    assert _rules(policy, _set(base, READ, condition=other_scope)) == ["P03"]
    detached = abac.condition(abac.Delegation((), (abac.Group(("x",), ("y",)),)))
    assert _rules(policy, _set(base, READ, condition=detached)) == ["P03"]


@pytest.mark.parametrize(
    ("role", "principal", "reason"),
    [
        # The literal broker condition on another holder.
        ("Role Based Access Control Administrator", "other", "Only the broker"),
        # Owner-equivalent roles with more than role assignments, also on the broker itself.
        ("User Access Administrator", "broker", "forbidden"),
        ("Owner", "broker", "forbidden"),
        ("own-role-with-policy-management", "broker", "more Owner-equivalent actions"),
    ],
)
def test_broker_condition_exemption_only_for_the_broker_with_rbac_administrator(
    policy: central_policy.CentralPolicy, role: str, principal: str, reason: str
) -> None:
    condition = {t.scope: t.condition for t in policy.broker_assignments()}[PERMITS_RG]
    plan = _set(
        _plan("approved"),
        READ,
        role_definition_name=role,
        principal_id=policy.broker_principal if principal == "broker" else TEST_PRINCIPAL,
        scope=PERMITS_RG,
        condition=condition,
    )
    p03 = [u for u in gate.check(policy, plan) if u.rule == "P03"]
    assert len(p03) == 1
    assert reason in p03[0].explanation


def _with_reference(plan: dict[str, Any], *refs: str) -> dict[str, Any]:
    """READ gets a principal that becomes known only at apply, through these references."""
    plan = _set(plan, READ, principal_id=None, role_definition_name="AcrPull")
    _resource(plan, READ)[1].setdefault("after_unknown", {})["principal_id"] = True
    for res in plan["configuration"]["root_module"]["resources"]:
        if res["address"] == READ:
            res.setdefault("expressions", {})["principal_id"] = {"references": list(refs)}
    return plan


def test_principal_through_a_reference_stays_unknown(policy: central_policy.CentralPolicy) -> None:
    """One reference proves no value either: `replace(x.principal_id, …)` refers to it as well."""
    deploy = "azurerm_user_assigned_identity.permits_deploy"
    plan = _plan("approved")
    one = _with_reference(plan, f"{deploy}.principal_id", deploy)
    assert _rules(policy, one) == ["E2"]
    two = _with_reference(plan, "var.x", f"{deploy}.principal_id", deploy, "var.other")
    assert _rules(policy, two) == ["E2"]


def test_fic_parent_known_only_at_apply(policy: central_policy.CentralPolicy) -> None:
    """The reference to the identity does not prove the parent (`replace(x.id, …)`)."""
    plan = _set(_plan("approved"), FIC, parent_id=None)
    _resource(plan, FIC)[1].setdefault("after_unknown", {})["parent_id"] = True
    assert _rules(policy, plan) == ["E2"]
    # A subject that is in the policy for no identity at all is P07 in any case.
    foreign = _set(plan, FIC, subject="repo:lindevoort/permits-api:pull_request")
    assert _rules(policy, foreign) == ["P07"]
    # A flexible federation stays P01, also if the parent is still unknown.
    flexible = _set(_plan("rejected"), "azapi_resource.org_federation", parent_id=None)
    _resource(flexible, "azapi_resource.org_federation")[1].setdefault("after_unknown", {})[
        "parent_id"
    ] = True
    assert ("P01", "azapi_resource.org_federation") in {
        (u.rule, u.address) for u in gate.check(policy, flexible)
    }


def test_missing_principal_type_is_a_warning(policy: central_policy.CentralPolicy) -> None:
    verdicts = gate.check(policy, _set(_plan("approved"), READ, principal_type=None))
    assert [(u.kind, u.rule) for u in verdicts] == [("warning", "W01")]


def test_unknown_principal_with_write_role(policy: central_policy.CentralPolicy) -> None:
    plan = _set(
        _plan("approved"),
        READ,
        principal_id="00000000-0000-4000-8000-0000000000ff",
        role_definition_name="Contributor",
    )
    assert _rules(policy, plan) == ["E3"]


def test_tenant_snapshot_gives_a_timestamp_warning(policy: central_policy.CentralPolicy) -> None:
    verdicts = gate.check(policy, _plan("approved"), model.load(LINDEVOORT))
    assert [u.rule for u in verdicts] == ["W02"]


def test_delete_and_no_op_do_not_count(policy: central_policy.CentralPolicy) -> None:
    plan = copy.deepcopy(_plan("rejected"))
    for r in plan["resource_changes"]:
        r["change"]["actions"] = ["delete"] if r["type"].endswith("assignment") else ["no-op"]
    assert gate.check(policy, plan) == []


def test_load_policy(policy: central_policy.CentralPolicy) -> None:
    assert policy.audience == "api://lindevoort-broker"
    r = policy.registration("lindevoort/permits-api", "production")
    assert r is not None
    assert r.repository_id == "7001"
    assert sorted(r.roles) == ["AcrPush", "Deployment Contributor"]
    assert policy.registration("lindevoort/unknown", "production") is None
    assert policy.federations()[0].subject == (
        "repo:lindevoort@4242001/permits-api@7001:environment:production:"
        "job_workflow_ref:lindevoort/platform/.github/workflows/deploy.yml@refs/heads/main"
    )
    assert policy.subscriptions() == (PROD, "/subscriptions/0a1b2c3d-0000-4000-8000-000000000002")


def _variant(tmp_path: Path, old: str, new: str) -> Path:
    text = (LINDEVOORT / "policy.yaml").read_text(encoding="utf-8")
    assert old in text
    path = tmp_path / "policy.yaml"
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    ("old", "new", "error"),
    [
        ("roles: [Deployment Contributor]", "roles: [Owner]", "is Owner-equivalent"),
        (
            "roles: [Deployment Contributor]",
            "roles: [Managed Identity Contributor]",
            "can write federations",
        ),
        ("environment: test", "environment: Test", r"must be \[a-z0-9-\] only"),
        (
            "/subscriptions/0a1b2c3d-0000-4000-8000-000000000002/resourceGroups/rg-permits",
            PROD,
            "touches",
        ),
        (
            "principal_id: 9e7f0b3c-2222-4c8d-8e22-000000000102",
            "principal_id: 9e7f0b3c-2222-4c8d-8e22-000000000901",
            "the broker itself is listed",
        ),
        ("role: Reader", "role: Contributor", "does more than read"),
        (
            "principal_id: 9e7f0b3c-2222-4c8d-8e22-000000000102",
            "principal_id: 9e7f0b3c-2222-4c8d-8e22-000000000103",
            "appears in more than one registration",
        ),
        (
            "name: id-permits-test",
            "name: id-permits-deploy",
            "name id-permits-deploy",
        ),
        (
            "- /subscriptions/0a1b2c3d-0000-4000-8000-000000000001/resourceGroups/rg-permits",
            "- /subscriptions/0a1b2c3d-0000-4000-8000-000000000001/resourceGroups/rg-x/../rg-y",
            "not a canonical ARM resource ID",
        ),
    ],
)
def test_policy_refuses_crossed_boundaries(tmp_path: Path, old: str, new: str, error: str) -> None:
    with pytest.raises(central_policy.PolicyError, match=error):
        central_policy.load(_variant(tmp_path, old, new))


def test_policy_misses_a_required_field(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text("github: {}\n", encoding="utf-8")
    with pytest.raises(central_policy.PolicyError, match="Required field"):
        central_policy.load(path)


def test_role_catalog(policy: central_policy.CentralPolicy) -> None:
    owner = policy.catalog.find("Owner")
    path = f"{PROD}/providers/Microsoft.Authorization/roleDefinitions/{owner.id}"
    assert policy.catalog.find(path) == owner
    assert policy.catalog.find(owner.id.upper()) == owner
    assert roles.owner_equivalent(owner)
    deploy = policy.catalog.find("Deployment Contributor")
    assert not roles.owner_equivalent(deploy)
    assert not roles.federation_writer(deploy)
    with pytest.raises(KeyError):
        policy.catalog.find("No Role")


def test_a_condition_only_limits_assignment_management(
    policy: central_policy.CentralPolicy,
) -> None:
    rbac = policy.catalog.find("Role Based Access Control Administrator")
    assert roles.only_manages_assignments(rbac)
    for name in ("Owner", "User Access Administrator"):
        assert not roles.only_manages_assignments(policy.catalog.find(name))
    own = roles.Definition(
        "own",
        "x",
        (
            "Microsoft.Authorization/roleAssignments/write",
            "Microsoft.Authorization/policyAssignments/delete",
        ),
    )
    assert roles.owner_equivalent(own)
    assert not roles.only_manages_assignments(own)


def _effective(b: central_policy.CentralPolicy, path: str, part: str) -> set[tuple[str, str]]:
    """The pairs that Azure allows on `path`: every broker condition on `path` or above it."""
    result: set[tuple[str, str]] = set()
    for m in b.broker_assignments():
        if model.within(path, m.scope):
            delegation = abac.recognize(m.condition)
            assert delegation is not None, m.scope
            result |= abac.pairs(getattr(delegation, part))
    return result


OLD = "9e7f0b3c-3333-4c8d-8e22-000000000999"


def test_effective_pairs_are_exactly_the_policy(policy: central_policy.CentralPolicy) -> None:
    """Across all scopes and their children the conditions allow exactly the registrations."""
    old = policy.registrations[0]
    b = replace(
        policy,
        retired=(retired_registration(f"{old.scopes[0]}/providers/Microsoft.Web/sites/old", OLD),),
    )

    def registered(path: str) -> set[tuple[str, str]]:
        return {
            (r.identity.principal_id.lower(), b.catalog.id(x).lower())
            for r in b.registrations
            for s in r.scopes
            if model.within(path, s)
            for x in r.roles
        }

    def retired(path: str) -> set[tuple[str, str]]:
        return {
            (u.principal_id.lower(), b.catalog.id(x).lower())
            for u in b.retired
            if model.within(path, u.scope)
            for x in u.roles
        }

    scopes = {s for r in b.registrations for s in r.scopes} | {u.scope for u in b.retired}
    paths = scopes | {f"{s}/providers/Microsoft.Storage/storageAccounts/kind" for s in scopes}
    paths |= {"/".join(s.split("/")[:3]) for s in scopes}
    for path in sorted(paths):
        assert _effective(b, path, "write") == registered(path), path
        assert _effective(b, path, "delete") == registered(path) | retired(path), path
    # The subscription itself allows nothing: no registration is there.
    assert not _effective(b, "/".join(old.scopes[0].split("/")[:3]), "write")


def retired_registration(scope: str, principal: str) -> central_policy.Retired:
    return central_policy.Retired(scope, principal, frozenset({"Deployment Contributor"}))


def test_condition_over_8_kb_is_refused() -> None:
    principals = tuple(f"{i:08x}-0000-4000-8000-000000000000" for i in range(300))
    group = abac.Group(("6c2f8a14-3b5d-4e7a-9f10-2a4b6c8d0e01",), principals)
    with pytest.raises(ValueError, match="8192"):
        abac.condition(abac.Delegation((group,), (group,)))
