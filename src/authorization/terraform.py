"""The input for `terraform/`: what the module needs from the central policy, as JSON.

`authorization policy terraform policy.yaml > terraform/policy.json` writes this file. The module
builds the ABAC conditions itself from the groups; tests/test_terraform.py checks that the result
per scope is literally equal to `abac.condition`. That way the condition does not exist as text in
two places, and a deviation in the HCL shows up at once.
"""

from typing import Any

from authorization import abac, azure_policy
from authorization.central_policy import CentralPolicy
from authorization.roles import BUILT_IN


def _groups(groups: tuple[abac.Group, ...]) -> list[dict[str, list[str]]]:
    return [{"roles": list(g.roles), "principals": list(g.principals)} for g in groups]


def _rg_name(rg_id: str) -> str:
    return rg_id.rstrip("/").rsplit("/", 1)[-1]


def input_data(b: CentralPolicy) -> dict[str, Any]:
    """Everything the Terraform module reads from the policy, in a fixed order."""
    work = {r.identity.name: r.identity for r in b.registrations}
    work |= {r.identity.name: r.identity for r in b.read}
    federations: dict[str, dict[str, str]] = {}
    for f in b.federations():
        if not f.identity.lower().startswith(b.identities_rg.lower() + "/"):
            continue  # runtime federations are managed by the workload's own team
        name = f.identity.rsplit("/", 1)[-1]
        if name in federations:
            raise ValueError(f"{name} has two federations; one identity per repo and environment.")
        federations[name] = {"issuer": f.issuer, "subject": f.subject}
    assignments = azure_policy.assignments(b)
    return {
        "identities_rg": {"id": b.identities_rg, "name": _rg_name(b.identities_rg)},
        "broker": {
            "name": b.broker_identity,
            "rg": {"id": b.broker_rg, "name": _rg_name(b.broker_rg)},
        },
        "work_identities": sorted(work),
        "federations": dict(sorted(federations.items())),
        "broker_assignments": {
            m.scope: {
                "write": _groups(m.delegation.write),
                "delete": _groups(m.delegation.delete),
            }
            for m in b.broker_assignments()
        },
        "allowed_federations": sorted({f.key for f in b.federations()}),
        "azure_policy": {
            "fic": [t.scope for n, t in assignments if n == azure_policy.FIC],
            "types": [t.scope for n, t in assignments if n == azure_policy.TYPES],
            "allowed_types": list(azure_policy.IDENTITY_TYPES),
        },
        "roles": [
            {
                "name": d.name,
                "id": d.id,
                "actions": list(d.actions),
                "not_actions": list(d.not_actions),
                "data_actions": list(d.data_actions),
            }
            for d in b.catalog.definitions
            if d not in BUILT_IN
        ],
        "subscriptions": sorted(
            {t.scope for n, t in assignments if n == azure_policy.FIC}, key=str.lower
        ),
        # Only where the broker can have leases; the cleaner does not read outside that.
        "broker_subscriptions": list(b.subscriptions()),
    }
