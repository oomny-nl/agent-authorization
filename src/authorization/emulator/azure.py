"""The azure-emulator: ARM roleAssignments with the broker's ABAC conditions, and Azure Policy
when resources are created.

Every Bearer token here is the principal ID of the caller; a real tenant verifies an Entra token.
What the emulator enforces follows from the policy, the way Terraform rolls it out:
- the broker may write and delete role assignments within its scopes, only if the ABAC condition
  from `policy.broker_assignments()` allows the pair (principal, role);
- the principal `administration` (the platform team through PIM) may do everything, except what
  Policy denies;
- a resource PUT passes the policy assignments from `azure_policy.assignments(policy)`.
Listings accept only the filters that ARM knows: `atScope()`, `assignedTo('<id>')` and
`principalId eq '<id>'`; without a filter everything under the scope is returned, in pages.
"""

import os
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from authorization import abac, azure_policy, central_policy
from authorization.model import within

ADMINISTRATOR = "administration"
_ASSIGNMENT = re.compile(
    r"(?P<scope>/subscriptions/.+?)/providers/Microsoft\.Authorization/roleAssignments"
    r"(?:/(?P<name>[^/]+))?$",
    re.IGNORECASE,
)
_FILTER = re.compile(r"(?:assignedTo\('(?P<a>[^']+)'\)|principalId eq '(?P<p>[^']+)')")
PAGE = 2


def _error(status: int, code: str, message: str) -> HTTPException:
    return HTTPException(status, {"error": {"code": code, "message": message}})


@dataclass
class State:
    """Role assignments and resources, the way ARM would store them."""

    policy: central_policy.CentralPolicy
    assignments: dict[str, dict[str, Any]] = field(default_factory=dict)
    resources: dict[str, dict[str, Any]] = field(default_factory=dict)

    def delegation(self, scope: str) -> abac.Delegation | None:
        """The recognized condition of the broker assignment that covers `scope`."""
        for m in self.policy.broker_assignments():
            if within(scope, m.scope):
                return abac.recognize(m.condition)
        return None

    def may(self, who: str, action: str, properties: dict[str, Any]) -> bool:
        """May `who` write or delete this role assignment?"""
        if who == ADMINISTRATOR:
            return True
        if who.lower() != self.policy.broker_principal.lower():
            return False
        delegation = self.delegation(properties["scope"])
        role = properties["roleDefinitionId"].rsplit("/", 1)[-1]
        return delegation is not None and abac.allowed(
            delegation, action, role, properties["principalId"], properties["principalType"]
        )


def _caller(request: Request) -> str:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        raise _error(401, "AuthenticationFailed", "Authorization: Bearer <principal> is missing")
    return header.split(" ", 1)[1].strip()


def _id(scope: str, name: str) -> str:
    return f"{scope}/providers/Microsoft.Authorization/roleAssignments/{name}"


def _write_assignment(state: State, who: str, scope: str, name: str, body: dict) -> dict:
    p = body.get("properties", {})
    properties = {
        "scope": scope,
        "roleDefinitionId": p["roleDefinitionId"],
        "principalId": p["principalId"],
        "principalType": p.get("principalType", ""),
        "description": p.get("description", ""),
        "createdBy": who,
    }
    if not state.may(who, "write", properties):
        raise _error(
            403,
            "AuthorizationFailed",
            f"{who} has no right to roleAssignments/write for this role and principal "
            f"on {scope} (ABAC condition).",
        )
    key = _id(scope, name).lower()
    role = properties["roleDefinitionId"].rsplit("/", 1)[-1].lower()
    for k, t in state.assignments.items():
        p2 = t["properties"]
        same = (
            p2["scope"].lower() == scope.lower()
            and p2["principalId"].lower() == properties["principalId"].lower()
            and p2["roleDefinitionId"].rsplit("/", 1)[-1].lower() == role
        )
        if k == key or same:
            raise _error(409, "RoleAssignmentExists", "The role assignment already exists.")
    item = {"id": _id(scope, name), "name": name, "properties": properties}
    state.assignments[key] = item
    return item


def _listing(state: State, scope: str, request: Request) -> dict[str, object]:
    filter_ = request.query_params.get("$filter", "")
    match = _FILTER.search(filter_)
    if filter_ and filter_ != "atScope()" and not match:
        raise _error(400, "InvalidFilter", f"Filter {filter_!r} is not supported")
    principal = (match["a"] or match["p"]).lower() if match else None
    everything = [
        t
        for t in state.assignments.values()
        if (within(t["properties"]["scope"], scope) or within(scope, t["properties"]["scope"]))
        and (filter_ != "atScope()" or t["properties"]["scope"].lower() == scope.lower())
        and (principal is None or t["properties"]["principalId"].lower() == principal)
    ]
    begin = int(request.query_params.get("$skiptoken", "0"))
    response: dict[str, object] = {"value": everything[begin : begin + PAGE]}
    if begin + PAGE < len(everything):
        response["nextLink"] = (
            f"{request.base_url}{scope.lstrip('/')}/providers/Microsoft.Authorization/"
            f"roleAssignments?api-version=2022-04-01&$skiptoken={begin + PAGE}"
        )
    return response


def _type(path: str) -> str:
    """The resource type from an ARM path: namespace plus the type segments."""
    segments = re.split("/providers/", path, flags=re.IGNORECASE)[-1].split("/")
    return "/".join([segments[0], *segments[1::2]])


def _resource(state: State, who: str, path: str, body: dict) -> dict:
    if who != ADMINISTRATOR and not any(
        who.lower() == r.identity.principal_id.lower() for r in state.policy.registrations
    ):
        raise _error(403, "AuthorizationFailed", f"{who} may not write anything on {path}.")
    resource = azure_policy.Resource(path, _type(path), body.get("properties", {}))
    for name, assignment in azure_policy.assignments(state.policy):
        effect = azure_policy.evaluate(azure_policy.load(name), assignment, resource)
        if effect == "Deny":
            raise _error(
                403,
                "RequestDisallowedByPolicy",
                f"Resource {resource.name} was denied by policy {name}.",
            )
    item = {"id": path, "type": resource.type, "properties": dict(resource.properties)}
    state.resources[path.lower()] = item
    return item


def _routes(app: FastAPI, state: State) -> None:
    @app.api_route("/{path:path}", methods=["GET", "PUT", "DELETE"])
    async def arm(path: str, request: Request) -> JSONResponse:
        who = _caller(request)
        path = "/" + path.rstrip("/")
        match = _ASSIGNMENT.match(path)
        header = {"x-ms-request-id": str(uuid.uuid4())}
        if match and match["name"] is None and request.method == "GET":
            return JSONResponse(_listing(state, match["scope"], request), headers=header)
        if match and match["name"]:
            return await _assignment(state, who, match, request, header)
        if request.method == "PUT":
            item = _resource(state, who, path, await request.json())
            return JSONResponse(item, status_code=201, headers=header)
        item = state.resources.get(path.lower())
        if item is None:
            raise _error(404, "ResourceNotFound", path)
        return JSONResponse(item, headers=header)


async def _assignment(
    state: State, who: str, match: re.Match[str], request: Request, header: dict[str, str]
) -> JSONResponse:
    key = _id(match["scope"], match["name"]).lower()
    if request.method == "PUT":
        item = _write_assignment(state, who, match["scope"], match["name"], await request.json())
        return JSONResponse(item, status_code=201, headers=header)
    item = state.assignments.get(key)
    if item is None:
        if request.method == "DELETE":
            return JSONResponse(None, status_code=204, headers=header)
        raise _error(404, "RoleAssignmentNotFound", key)
    if request.method == "DELETE":
        if not state.may(who, "delete", item["properties"]):
            raise _error(403, "AuthorizationFailed", f"{who} may not delete this assignment.")
        del state.assignments[key]
    return JSONResponse(item, headers=header)


def create_app(policy: central_policy.CentralPolicy) -> FastAPI:
    """Build the emulator for this policy."""
    app = FastAPI(title="azure-emulator")
    state = State(policy)
    app.state.state = state

    @app.exception_handler(HTTPException)
    async def arm_error(_: Request, error: HTTPException) -> JSONResponse:
        return JSONResponse(error.detail, status_code=error.status_code)

    @app.get("/health")
    def healthy() -> dict[str, str]:
        return {"status": "ok"}

    _routes(app, state)
    return app


def main() -> None:
    """Start the emulator on port 8000."""
    path = os.environ.get("AZURE_POLICY", "examples/lindevoort/policy.yaml")
    policy = central_policy.load(Path(path))
    uvicorn.run(create_app(policy), host="0.0.0.0", port=8000)  # noqa: S104
