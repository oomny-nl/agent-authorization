"""The chain over HTTP: OIDC discovery and JWKS, the GitHub REST API, ARM with ABAC, the cleaner."""

import subprocess
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from authorization import demo
from authorization.broker.rbac import AzureDeniedError, RoleAssignment
from tests.conftest import LINDEVOORT

pytestmark = pytest.mark.integration


def _leases(stage: demo.Stage) -> int:
    arm = stage.arm(stage.policy.broker_principal)
    return sum(len(arm.listing(a)) for a in stage.policy.subscriptions())


def _revoke(stage: demo.Stage, token: object) -> int:
    header = {"Authorization": f"Bearer {token}"}
    return stage.broker.post("/revoke", headers=header).json()["revoked"]


def test_valid_job_receives_rights_and_revokes_them(stage: demo.Stage) -> None:
    token = stage.run()["token"]
    response = stage.grant(token)
    assert response.status_code == 200, response.text
    assert {t["role"] for t in response.json()["assignments"]} == {
        "Deployment Contributor",
        "AcrPush",
    }
    assert _revoke(stage, token) == 2
    assert _leases(stage) == 0


def test_other_audience_is_denied(stage: demo.Stage) -> None:
    response = stage.grant(stage.run(audience="api://AzureADTokenExchange")["token"])
    assert response.status_code == 401
    assert "audience" in response.json()["detail"].lower()


def test_foreign_key_with_real_kid_is_denied(stage: demo.Stage) -> None:
    real = str(stage.run()["token"])
    counterfeit = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    token = jwt.encode(
        jwt.decode(real, options={"verify_signature": False}),
        counterfeit,
        algorithm="RS256",
        headers={"kid": jwt.get_unverified_header(real)["kid"]},
    )
    assert stage.grant(token).status_code == 401


def test_without_approval_and_from_a_pull_request(stage: demo.Stage) -> None:
    assert stage.grant(stage.run(approvals=[])["token"]).status_code == 403
    pr = stage.run(event="pull_request", ref="refs/pull/7/merge", actor="coding-agent[bot]")
    assert stage.grant(pr["token"]).status_code == 403
    assert _leases(stage) == 0


def test_abac_denies_owner_even_for_the_broker(stage: demo.Stage) -> None:
    scope = stage.policy.production[0]
    owner = stage.policy.catalog.find("Owner")
    assignment = RoleAssignment(
        "00000000-0000-4000-8000-0000000000aa",
        scope,
        owner.id,
        "9e7f0b3c-2222-4c8d-8e22-000000000103",
        "authorization v=2 by-hand",
    )
    with pytest.raises(AzureDeniedError):
        stage.arm(stage.policy.broker_principal).assign(assignment)


def test_cleaner_as_its_own_process_removes_forgotten_leases(stage: demo.Stage) -> None:
    """The runner fails before revoking; the cleaner CLI cleans up after the expiry."""
    assert stage.grant(stage.run()["token"]).status_code == 200
    assert _leases(stage) == 2
    later = (datetime.now(UTC) + timedelta(minutes=61)).isoformat()
    policy = str(LINDEVOORT / "policy.yaml")
    out = subprocess.run(  # noqa: S603
        ["authorization", "cleanup", "--policy", policy, "--now", later],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
        env={
            "PATH": "/opt/venv/bin:/usr/bin:/bin",
            "BROKER_ARM_URL": str(stage.azure.base_url),
            "BROKER_ARM_TOKEN": stage.policy.broker_principal,
        },
    )
    assert out.returncode == 0, out.stdout + out.stderr
    assert _leases(stage) == 0
