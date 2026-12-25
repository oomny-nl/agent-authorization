"""The Terraform module reads the policy as JSON and builds the ABAC conditions and roles itself."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from authorization import azure_policy, central_policy, terraform

TERRAFORM = Path(__file__).resolve().parents[1] / "terraform"


def test_policy_json_is_up_to_date(policy: central_policy.CentralPolicy) -> None:
    """`terraform/policy.json` is the output of `authorization policy terraform` on the example."""
    stored = json.loads((TERRAFORM / "policy.json").read_text(encoding="utf-8"))
    assert stored == terraform.input_data(policy)


def test_input_covers_every_federation_and_scope(policy: central_policy.CentralPolicy) -> None:
    input_data = terraform.input_data(policy)
    assert input_data["work_identities"] == sorted(input_data["federations"])
    assert set(input_data["allowed_federations"]) == {f.key for f in policy.federations()}
    assert sorted(input_data["broker_assignments"], key=str.lower) == [
        t.scope for t in policy.broker_assignments()
    ]
    assert [r["name"] for r in input_data["roles"]] == ["Deployment Contributor"]
    # The broker only reads where it can have leases, not in the runtime subscriptions.
    assert input_data["broker_subscriptions"] == list(policy.subscriptions())
    assert set(input_data["broker_subscriptions"]) <= set(input_data["subscriptions"])


@pytest.mark.parametrize("name", [azure_policy.FIC, azure_policy.TYPES])
def test_policy_definition_fits_the_azure_limits(name: str) -> None:
    """Microsoft Learn: displayName at most 128 characters, description at most 512."""
    definition = azure_policy.load(name)
    assert len(definition["displayName"]) <= 128
    assert len(definition["description"]) <= 512


def _console(expression: str) -> object:
    out = subprocess.run(
        ["terraform", "console"],  # noqa: S607
        input=f"jsonencode({expression})",
        cwd=TERRAFORM,
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    ).stdout
    return json.loads(json.loads(out))


@pytest.mark.skipif(shutil.which("terraform") is None, reason="terraform is not installed")
def test_terraform_conditions_equal_python(policy: central_policy.CentralPolicy) -> None:
    """The condition from terraform/broker.tf equals `abac.condition` literally, per scope."""
    if not (TERRAFORM / ".terraform").is_dir():
        pytest.skip("terraform init has not been run (make terraform)")
    expected = {t.scope: t.condition for t in policy.broker_assignments()}
    assert _console("local.conditions") == expected
