"""Verification of the GitHub OIDC token that a workflow gives to the broker."""

from collections.abc import Callable
from typing import Any

import httpx
import jwt

# `environment` is not in here: `grant` denies a job without an environment with its own reason,
# and revoking does not need it.
REQUIRED = [
    "exp",
    "iat",
    "iss",
    "aud",
    "sub",
    "repository",
    "repository_id",
    "repository_owner_id",
    "event_name",
    "ref",
    "sha",
    "actor_id",
    "run_id",
    "run_attempt",
    "check_run_id",
    "job_workflow_ref",
    "runner_environment",
]


class TokenError(PermissionError):
    """The token is invalid, expired, for another audience or from another issuer."""


KeyFinder = Callable[[str], Any]


def jwks_finder(issuer: str) -> KeyFinder:
    """Find the signing key through the issuer's discovery document (cached)."""
    configuration = httpx.get(f"{issuer}/.well-known/openid-configuration", timeout=10)
    configuration.raise_for_status()
    client = jwt.PyJWKClient(configuration.json()["jwks_uri"], cache_keys=True, lifespan=600)
    return lambda token: client.get_signing_key_from_jwt(token).key


class TokenVerifier:
    """Verifies signature (RS256), issuer, audience, lifetime and required claims."""

    def __init__(self, issuer: str, audience: str, finder: KeyFinder | None = None) -> None:
        self._issuer = issuer
        self._audience = audience
        self._finder = finder

    def verify(self, token: str) -> dict[str, Any]:
        """Return the claims of a valid token.

        Raises:
            TokenError: with the reason why the token is not valid.
        """
        try:
            if self._finder is None:
                self._finder = jwks_finder(self._issuer)
            key = self._finder(token)
            return jwt.decode(
                token,
                key,
                algorithms=["RS256"],
                audience=self._audience,
                issuer=self._issuer,
                leeway=30,
                options={"require": REQUIRED},
            )
        except (jwt.PyJWTError, httpx.HTTPError) as error:
            raise TokenError(f"Token denied: {error}") from error
