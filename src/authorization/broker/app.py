"""HTTP entry of the broker (FastAPI). Start with `authorization broker`.

Configuration through the environment:
    BROKER_POLICY        path to policy.yaml
    BROKER_REGISTER      path to the SQLite register (on a persistent volume)
    BROKER_ISSUER        issuer of the tokens (default: GitHub Actions)
    BROKER_GITHUB_URL    REST API of GitHub (default https://api.github.com)
    BROKER_GITHUB_TOKEN  token with read-only rights on actions, environments and contents
    BROKER_ARM_URL       ARM endpoint (default https://management.azure.com)
    BROKER_ARM_TOKEN     fixed token, only for the azure-emulator; otherwise the managed identity

The cleaner is its own process (`authorization cleanup`); the broker cleans up nothing
periodically.
"""

import logging
import os
from collections.abc import Callable
from pathlib import Path

import httpx
import uvicorn
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from authorization import central_policy
from authorization.broker.decision import RequestDeniedError
from authorization.broker.oidc import TokenError, TokenVerifier
from authorization.broker.rbac import ARM, AzureArm, AzureDeniedError, managed_identity_token
from authorization.broker.register import Register, RegisterError
from authorization.broker.service import Broker, RevokeError
from authorization.broker.source import GitHubSource
from authorization.github import ISSUER


class GrantRequest(BaseModel):
    """Body of POST /grant."""

    request: str


def _bearer(header: str | None) -> str:
    if not header or not header.lower().startswith("bearer "):
        raise HTTPException(401, "Authorization: Bearer <GitHub OIDC token> is missing")
    return header.split(" ", 1)[1].strip()


_ERROR_CODES: dict[type[Exception], int] = {
    TokenError: 401,
    RequestDeniedError: 403,
    AzureDeniedError: 403,
    RevokeError: 502,
    RegisterError: 503,
}


def _error_to(code: int) -> Callable[[Request, Exception], JSONResponse]:
    def handle(_: Request, error: Exception) -> JSONResponse:
        return JSONResponse({"detail": str(error)}, status_code=code)

    return handle


def create_app(broker: Broker, verifier: TokenVerifier) -> FastAPI:
    """Build the app: only /health, /grant and /revoke."""
    app = FastAPI(title="authorization-broker")
    for kind, code in _ERROR_CODES.items():
        app.add_exception_handler(kind, _error_to(code))
    catalog = broker.policy.catalog

    @app.get("/health")
    def healthy() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/grant")
    def grant(body: GrantRequest, authorization: str | None = Header(None)) -> dict[str, object]:
        grant = broker.grant(verifier.verify(_bearer(authorization)), body.request)
        return {
            "grant": grant.grant_id,
            "client_id": grant.client_id,
            "identity": grant.identity,
            "expires": grant.expires.isoformat(),
            "assignments": [
                {"role": catalog.name(t.role_id), "scope": t.scope} for t in grant.assignments
            ],
        }

    @app.post("/revoke")
    def revoke(authorization: str | None = Header(None)) -> dict[str, int]:
        token = verifier.verify(_bearer(authorization))
        return {"revoked": broker.revoke(token)}

    return app


def azure_from_environment(policy: central_policy.CentralPolicy) -> AzureArm:
    """ARM client with the fixed emulator token or the managed identity of this process."""
    fixed = os.environ.get("BROKER_ARM_TOKEN")
    client = httpx.Client(base_url=os.environ.get("BROKER_ARM_URL", ARM), timeout=30)
    return AzureArm(
        (lambda: fixed) if fixed else managed_identity_token, policy.broker_principal, client
    )


def github_from_environment() -> GitHubSource:
    """GitHub source with a read token.

    ponytail: one fixed token from the environment. Limit: a token that expires stops the broker.
    Upgrade: a GitHub App with installation tokens (actions:read, environments:read,
    contents:read), obtained with the key from Key Vault.
    """
    client = httpx.Client(
        base_url=os.environ.get("BROKER_GITHUB_URL", "https://api.github.com"),
        headers={"Authorization": f"Bearer {os.environ['BROKER_GITHUB_TOKEN']}"},
        timeout=15,
    )
    return GitHubSource(client)


def main() -> None:
    """Start the broker on port 8000."""
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    policy = central_policy.load(Path(os.environ["BROKER_POLICY"]))
    register = Register(Path(os.environ["BROKER_REGISTER"]))
    register.claim()
    broker = Broker(policy, github_from_environment(), azure_from_environment(policy), register)
    verifier = TokenVerifier(os.environ.get("BROKER_ISSUER", ISSUER), policy.audience)
    uvicorn.run(create_app(broker, verifier), host="0.0.0.0", port=8000)  # noqa: S104
