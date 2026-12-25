"""The Policy evaluator on the definitions that Terraform assigns (`terraform/policies/*.json`).

This checks the meaning of that JSON the way this evaluator reads it; whether Azure evaluates it
the same way is the acceptance test in a real tenant (docs/DESIGN.md).
"""

from dataclasses import replace

import pytest

from authorization import azure_policy, central_policy

FIC_TYPE = "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials"


def _fic(rule: central_policy.FederationRule, **otherwise: object) -> azure_policy.Resource:
    properties = {
        "issuer": rule.issuer,
        "subject": rule.subject,
        "audiences": [rule.audience],
    } | otherwise
    return azure_policy.Resource(
        f"{rule.identity}/federatedIdentityCredentials/f", FIC_TYPE, properties
    )


def _effects(policy: central_policy.CentralPolicy, resource: azure_policy.Resource) -> list[str]:
    result = []
    for name, assignment in azure_policy.assignments(policy):
        effect = azure_policy.evaluate(azure_policy.load(name), assignment, resource)
        if effect:
            result.append(f"{name}:{effect}")
    return result


def test_every_registered_federation_is_allowed(policy: central_policy.CentralPolicy) -> None:
    for rule in policy.federations():
        assert _effects(policy, _fic(rule)) == [], rule


def _deploy(policy: central_policy.CentralPolicy) -> central_policy.FederationRule:
    return policy.federations()[0]


def _read(policy: central_policy.CentralPolicy) -> central_policy.FederationRule:
    return next(f for f in policy.federations() if ":pull_request:" in f.subject)


@pytest.mark.parametrize(
    "change",
    [
        pytest.param(lambda r: {"subject": r.subject.replace("main", "Main")}, id="ref-uppercase"),
        pytest.param(
            lambda r: {"subject": r.subject.replace("production", "Production")}, id="environment"
        ),
        pytest.param(
            lambda r: {"issuer": "https://Token.actions.githubusercontent.com"}, id="issuer"
        ),
        pytest.param(lambda r: {"issuer": "https://other.issuer"}, id="other-issuer"),
        pytest.param(lambda r: {"audiences": [r.audience, "api://other"]}, id="extra-audience"),
        pytest.param(lambda r: {"audiences": ["api://other"]}, id="other-audience"),
        pytest.param(
            lambda r: {"claimsMatchingExpression": {"value": "claims['sub'] eq 'x'"}},
            id="flexible",
        ),
    ],
)
def test_deviating_federation_is_denied(policy: central_policy.CentralPolicy, change) -> None:
    rule = _deploy(policy)
    assert _effects(policy, _fic(rule, **change(rule))) == ["fic-policy:Deny"]


def test_subject_belongs_to_exactly_one_identity(policy: central_policy.CentralPolicy) -> None:
    """The read subject on the broker, or the subject of repo A on the identity of repo B."""
    read = _read(policy)
    on_broker = replace(read, identity=policy.broker_id())
    assert _effects(policy, _fic(on_broker)) == ["fic-policy:Deny"]
    case_portal = next(f for f in policy.federations() if "case-portal" in f.subject)
    swapped = replace(_deploy(policy), identity=case_portal.identity)
    assert _effects(policy, _fic(swapped)) == ["fic-policy:Deny"]


def test_resource_id_of_the_identity_is_case_insensitive(
    policy: central_policy.CentralPolicy,
) -> None:
    rule = _deploy(policy)
    assert _effects(policy, _fic(replace(rule, identity=rule.identity.upper()))) == []


def test_identities_rg_holds_only_identities(policy: central_policy.CentralPolicy) -> None:
    app = azure_policy.Resource(
        f"{policy.identities_rg}/providers/Microsoft.App/containerApps/ca-leak",
        "Microsoft.App/containerApps",
    )
    assert _effects(policy, app) == ["identity-types-policy:Deny"]
    identity = azure_policy.Resource(
        policy.identity_id("id-new"), "Microsoft.ManagedIdentity/userAssignedIdentities"
    )
    assert _effects(policy, identity) == []
    elsewhere = azure_policy.Resource(
        "/subscriptions/0a1b2c3d-0000-4000-8000-000000000001/resourceGroups/rg-cases/providers/"
        "Microsoft.App/containerApps/ca-cases",
        "Microsoft.App/containerApps",
    )
    assert _effects(policy, elsewhere) == []


def test_unknown_construct_is_an_error() -> None:
    definition = {"mode": "All", "policyRule": {"if": {"field": "type", "odd": 1}, "then": {}}}
    resource = azure_policy.Resource("/subscriptions/x/resourceGroups/y/providers/A/b/c", "A/b")
    with pytest.raises(azure_policy.AzurePolicyError):
        azure_policy.evaluate(definition, azure_policy.Assignment("/subscriptions/x"), resource)
    with pytest.raises(azure_policy.AzurePolicyError, match="Mode"):
        azure_policy.evaluate(
            {"mode": "Indexed"}, azure_policy.Assignment("/subscriptions/x"), resource
        )


def test_runtime_identity_in_another_subscription_falls_under_the_policy(
    policy: central_policy.CentralPolicy,
) -> None:
    identity = (
        "/subscriptions/0a1b2c3d-0000-4000-8000-000000000009/resourceGroups/rg-aks/providers/"
        "Microsoft.ManagedIdentity/userAssignedIdentities/id-cases-runtime"
    )
    rule = central_policy.FederationRule(
        identity, "https://aks.test/oidc", "system:serviceaccount:cases:portal"
    )
    b = replace(policy, runtime=(rule,))
    assert _effects(b, _fic(rule)) == []
    assert _effects(b, _fic(replace(rule, subject="system:serviceaccount:x:y"))) == [
        "fic-policy:Deny"
    ]
