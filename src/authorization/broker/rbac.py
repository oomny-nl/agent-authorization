"""Create, read back, delete and list role assignments through the ARM REST API.

In production the same client talks to management.azure.com (with its own managed identity), in the
demo to the azure-emulator. The description of every assignment carries the grant, the run, the
job, the commit and the expiry, short and machine-readable. That puts the state of the leases in
Azure itself: the cleaner finds expired assignments without the broker.

Listing happens per subscription without a filter (at, above and below), paginated through
`nextLink`; `createdBy` and the description prefix are filtered locally. As `$filter` the ARM API
only knows `atScope()`, `assignedTo('{id}')` and `principalId eq '{id}'`.
"""

import os
import re
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

import httpx

NAMESPACE = uuid.UUID("5d1e0c2a-8b47-4f3e-a6c9-2e7b1d0f9a83")
PREFIX = "authorization v=2 "
# Own limit; Azure allows 2,048 characters (Microsoft Learn, roleAssignments).
MAX_DESCRIPTION = 512
_DESCRIPTION = re.compile(
    r"^authorization v=2 grant=(?P<grant>[0-9a-f-]{36}) run=(?P<run>\S+) "
    r"job=(?P<job>\d+) sha=(?P<sha>[0-9a-f]{7}) expires=(?P<expires>\S+)$"
)
ARM = "https://management.azure.com"
API = "2022-04-01"
_ROLE_DEFINITION = "/providers/Microsoft.Authorization/roleDefinitions/"
_ASSIGNMENTS = "/providers/Microsoft.Authorization/roleAssignments"


class AzureDeniedError(PermissionError):
    """Azure denies the assignment (for example through the ABAC condition on the broker)."""


class AlreadyExistsError(RuntimeError):
    """The same role on the same scope for the same principal already exists under another name."""


@dataclass(frozen=True)
class RoleAssignment:
    """An assignment the way the broker creates it or reads it back."""

    name: str
    scope: str
    role_id: str
    principal_id: str
    description: str
    created_by: str = ""

    def _field(self, key: str) -> str | None:
        match = _DESCRIPTION.match(self.description)
        return match[key] if match else None

    @property
    def grant_id(self) -> str | None:
        """The grant ID from the description."""
        return self._field("grant")

    @property
    def run(self) -> str | None:
        """`<repo>#<run>.<attempt>` from the description."""
        return self._field("run")

    @property
    def job(self) -> int | None:
        """The `check_run_id` from the description."""
        job = self._field("job")
        return int(job) if job else None

    @property
    def expires(self) -> datetime | None:
        """The expiry from the description; None if the description is not ours."""
        moment = self._field("expires")
        return datetime.fromisoformat(moment) if moment else None

    @property
    def id(self) -> str:
        """The full resource ID."""
        return f"{self.scope}{_ASSIGNMENTS}/{self.name}"


@dataclass(frozen=True)
class Lease:
    """What a grant puts in the description."""

    grant_id: str
    run: str
    job: int
    sha: str
    expires: datetime


def description(lease: Lease) -> str:
    """The description of an assignment.

    Raises:
        ValueError: if the description becomes longer than MAX_DESCRIPTION.
    """
    text = (
        f"{PREFIX}grant={lease.grant_id} run={lease.run} job={lease.job} "
        f"sha={lease.sha[:7]} expires={lease.expires.astimezone(UTC).isoformat()}"
    )
    if len(text) > MAX_DESCRIPTION or not _DESCRIPTION.match(text):
        raise ValueError(f"Description invalid or longer than {MAX_DESCRIPTION}: {text!r}")
    return text


def build_assignment(lease: Lease, scope: str, role_id: str, principal_id: str) -> RoleAssignment:
    """An assignment with a fixed name per grant, scope, role and principal (idempotent)."""
    key = f"{lease.grant_id}|{scope.lower()}|{role_id.lower()}|{principal_id.lower()}"
    name = str(uuid.uuid5(NAMESPACE, key))
    return RoleAssignment(name, scope, role_id.lower(), principal_id, description(lease))


class Rbac(Protocol):
    """What the broker and the cleaner need from Azure RBAC."""

    def assign(self, t: RoleAssignment) -> None:
        """Create the assignment (principalType ServicePrincipal)."""
        ...

    def get(self, t: RoleAssignment) -> RoleAssignment | None:
        """Read back the assignment with this name, or None."""
        ...

    def delete(self, t: RoleAssignment) -> None:
        """Delete the assignment; an assignment that is already gone is no error."""
        ...

    def listing(self, subscription: str) -> list[RoleAssignment]:
        """All assignments the broker created under this subscription."""
        ...


TokenSource = Callable[[], str]


def managed_identity_token() -> str:
    """An ARM token of the broker's own managed identity.

    Container Apps and App Service provide IDENTITY_ENDPOINT and IDENTITY_HEADER; elsewhere IMDS.
    """
    endpoint = os.environ.get("IDENTITY_ENDPOINT")
    if endpoint:
        response = httpx.get(
            endpoint,
            params={"resource": ARM + "/", "api-version": "2019-08-01"},
            headers={"X-IDENTITY-HEADER": os.environ["IDENTITY_HEADER"]},
            timeout=10,
        )
    else:
        response = httpx.get(
            "http://169.254.169.254/metadata/identity/oauth2/token",
            params={"resource": ARM + "/", "api-version": "2018-02-01"},
            headers={"Metadata": "true"},
            timeout=10,
        )
    response.raise_for_status()
    return response.json()["access_token"]


def _from_arm(item: dict[str, Any]) -> RoleAssignment:
    p = item["properties"]
    return RoleAssignment(
        item["name"],
        p["scope"],
        p["roleDefinitionId"].rsplit("/", 1)[-1].lower(),
        p["principalId"],
        p.get("description") or "",
        p.get("createdBy") or "",
    )


class AzureArm:
    """Azure RBAC through the ARM REST API (roleAssignments, api-version 2022-04-01).

    Not tested against a real tenant; the demo and the tests run against the azure-emulator.
    """

    def __init__(
        self, token: TokenSource, broker_principal: str, client: httpx.Client | None = None
    ) -> None:
        self._token = token
        self._broker = broker_principal.lower()
        self._client = client or httpx.Client(base_url=ARM, timeout=30)
        self._cache: tuple[str, float] | None = None
        self.last_request: str | None = None

    def _headers(self) -> dict[str, str]:
        if self._cache is None or self._cache[1] < time.monotonic():
            self._cache = (self._token(), time.monotonic() + 600)
        return {"Authorization": f"Bearer {self._cache[0]}"}

    def _remember(self, response: httpx.Response) -> httpx.Response:
        self.last_request = response.headers.get("x-ms-request-id")
        return response

    def assign(self, t: RoleAssignment) -> None:
        subscription = "/".join(t.scope.split("/")[:3])
        payload = {
            "properties": {
                "roleDefinitionId": f"{subscription}{_ROLE_DEFINITION}{t.role_id}",
                "principalId": t.principal_id,
                "principalType": "ServicePrincipal",
                "description": t.description,
            }
        }
        response = self._remember(
            self._client.put(
                t.id, params={"api-version": API}, json=payload, headers=self._headers()
            )
        )
        if response.status_code == 403:
            raise AzureDeniedError(f"Azure denies the assignment: {response.text[:300]}")
        if response.status_code == 409:
            raise AlreadyExistsError(f"Assignment already exists: {response.text[:300]}")
        response.raise_for_status()

    def get(self, t: RoleAssignment) -> RoleAssignment | None:
        response = self._remember(
            self._client.get(t.id, params={"api-version": API}, headers=self._headers())
        )
        if response.status_code == 404:
            return None
        response.raise_for_status()
        return _from_arm(response.json())

    def delete(self, t: RoleAssignment) -> None:
        response = self._remember(
            self._client.delete(t.id, params={"api-version": API}, headers=self._headers())
        )
        if response.status_code == 403:
            raise AzureDeniedError(f"Azure denies the deletion: {response.text[:300]}")
        if response.status_code not in (200, 204, 404):
            response.raise_for_status()

    def listing(self, subscription: str) -> list[RoleAssignment]:
        path: str | None = f"{subscription}{_ASSIGNMENTS}"
        params: dict[str, str] | None = {"api-version": API}
        result = []
        while path:
            response = self._client.get(path, params=params, headers=self._headers())
            response.raise_for_status()
            data = response.json()
            result += [
                t
                for t in map(_from_arm, data.get("value", []))
                if t.created_by.lower() == self._broker and t.description.startswith(PREFIX)
            ]
            path, params = data.get("nextLink"), None
        return result
