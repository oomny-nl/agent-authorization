"""Shared fixtures: the tenant snapshot and the policy of Lindevoort, and a token factory."""

import time
import uuid
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from authorization import central_policy, model
from authorization.github import Run, claims

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
LINDEVOORT = EXAMPLES / "lindevoort"
ISSUER = "https://issuer.test"
AUDIENCE = "api://lindevoort-broker"
PERMITS = "lindevoort/permits-api"


@pytest.fixture(scope="session")
def tenant() -> model.Tenant:
    return model.load(LINDEVOORT)


@pytest.fixture(scope="session")
def policy() -> central_policy.CentralPolicy:
    return central_policy.load(LINDEVOORT / "policy.yaml")


def deploy(**fields: object) -> Run:
    """A deploy run from main through environment production; fields override."""
    base: dict[str, object] = {
        "repo": PERMITS,
        "repo_id": 7001,
        "owner_id": 4242001,
        "event": "push",
        "ref": "refs/heads/main",
        "environment": "production",
    }
    return Run(**(base | fields))  # ty: ignore[invalid-argument-type]


class SigningKey:
    """An RSA key that signs tokens like the issuer does."""

    def __init__(self) -> None:
        self.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def sign(self, run: Run, **extra: object) -> str:
        now = int(time.time())
        content = {
            **claims(run),
            "iss": ISSUER,
            "aud": AUDIENCE,
            "iat": now,
            "nbf": now,
            "exp": now + 300,
            "jti": uuid.uuid4().hex,
        }
        return jwt.encode(content | extra, self.private, algorithm="RS256")


@pytest.fixture(scope="session")
def key() -> SigningKey:
    return SigningKey()
