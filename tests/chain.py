"""The demo chain in one process: github-emulator, azure-emulator and broker through TestClient.

TestClient is an httpx.Client, so the broker uses the same `GitHubSource` and `AzureArm` clients
here as in compose; only the transport differs.
"""

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jwt
from fastapi.testclient import TestClient

from authorization import central_policy
from authorization.broker.app import create_app
from authorization.broker.oidc import TokenVerifier
from authorization.broker.rbac import AzureArm, Rbac
from authorization.broker.register import Register
from authorization.broker.service import Broker
from authorization.broker.source import GitHubSource
from authorization.emulator import azure, github

ISSUER = "http://github.test"


@dataclass
class Chain:
    """The three services and what the tests need next to them."""

    policy: central_policy.CentralPolicy
    github: TestClient
    azure: TestClient
    broker: TestClient
    service: Broker
    register: Register
    verifier: TokenVerifier
    path: Path


def _finder(client: TestClient) -> Callable[[str], Any]:
    keys = jwt.PyJWKSet.from_dict(client.get("/.well-known/jwks").json())

    def find(token: str) -> Any:
        kid = jwt.get_unverified_header(token).get("kid")
        for k in keys.keys:
            if k.key_id == kid:
                return k.key
        raise jwt.PyJWKClientError(f"No key with kid {kid!r}")

    return find


def build(
    tenant_directory: Path, register: Path, rbac: Callable[[AzureArm], Rbac] | None = None
) -> Chain:
    """Build the chain on a tenant directory; the register goes into `register`.

    `rbac` can wrap the broker's ARM client, to imitate outages.
    """
    policy = central_policy.load(tenant_directory / "policy.yaml")
    gh = TestClient(github.create_app(ISSUER, tenant_directory))
    az = TestClient(azure.create_app(policy))
    arm = AzureArm(lambda: policy.broker_principal, policy.broker_principal, az)
    reg = Register(register)
    service = Broker(policy, GitHubSource(gh), rbac(arm) if rbac else arm, reg)
    verifier = TokenVerifier(ISSUER, policy.audience, _finder(gh))
    app = create_app(service, verifier)
    return Chain(policy, gh, az, TestClient(app), service, reg, verifier, register)
