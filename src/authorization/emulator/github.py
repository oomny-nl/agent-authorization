"""The github-emulator: tokens the way GitHub Actions issues them, plus the REST paths the broker
reads (jobs, approvals, environments, repo, contents).

The repos and environments come from a tenant snapshot (`tenant.yaml`), by default the way the
remediation plan leaves them (`remediation.apply`): the broker only works after that rollout.
access.yaml per repo comes from `access/<repo>.yaml`, unless a run supplies its own content for its
commit. A run is created through `POST /emulator/run`; that does not exist in GitHub and is only
for the demo. The only difference from GitHub in the tokens is `iss`; the broker is given that
issuer explicitly.
"""

import itertools
import os
import secrets
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jwt
import jwt.algorithms
import uvicorn
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from authorization import model, remediation
from authorization.github import Run, claims


class Review(BaseModel):
    """A review of the deployment in this run."""

    login: str
    id: int
    kind: str = "User"
    state: str = "approved"


class RunRequest(BaseModel):
    """A run with one job, and the token of that job."""

    repo: str
    event: str = "push"
    ref: str = "refs/heads/main"
    workflow: str = ".github/workflows/deploy.yml"
    reusable: str | None = None
    environment: str | None = None
    actor: str = "developer"
    actor_id: int = 1001
    run_attempt: int = 1
    approvals: list[Review] = []
    started_minutes_ago: int = 0
    status: str = "in_progress"
    runner: str = "github-hosted"
    access: str | None = None
    audience: str


@dataclass
class _Job:
    repo: str
    run_id: int
    run_attempt: int
    sha: str
    status: str
    started: datetime


@dataclass
class State:
    """The runs, jobs and commits the emulator knows."""

    tenant: model.Tenant
    access_directory: Path
    jobs: dict[int, _Job] = field(default_factory=dict)
    reviews: dict[int, list[tuple[Review, str]]] = field(default_factory=dict)
    commits: dict[tuple[str, str], str] = field(default_factory=dict)
    counter: itertools.count = field(default_factory=lambda: itertools.count(9001))

    def repo(self, org: str, name: str) -> model.Repo:
        repo = self.tenant.repo(f"{org}/{name}")
        if repo is None:
            raise HTTPException(404, "Not Found")
        return repo


def _environment(o: model.Environment) -> dict[str, Any]:
    rules = []
    if o.reviewers:
        rules.append(
            {
                "type": "required_reviewers",
                "prevent_self_review": o.prevent_self_review,
                "reviewers": [{"type": "User", "reviewer": {"login": r}} for r in o.reviewers],
            }
        )
    policy = {"protected_branches": False, "custom_branch_policies": True} if o.branches else None
    return {
        "name": o.name,
        "protection_rules": rules,
        "can_admins_bypass": o.admins_bypass,
        "deployment_branch_policy": policy,
    }


def _token(state: State, v: RunRequest, job_id: int, sha: str, key: Any) -> str:
    repo = state.tenant.repo(v.repo)
    if repo is None:
        raise HTTPException(404, f"Repo {v.repo} is not in the tenant snapshot")
    run = Run(
        repo=repo.name,
        repo_id=repo.id,
        owner_id=state.tenant.owner_id,
        event=v.event,
        ref=v.ref,
        workflow=v.workflow,
        environment=v.environment,
        actor=v.actor,
        actor_id=v.actor_id,
        run_id=state.jobs[job_id].run_id,
        run_attempt=v.run_attempt,
        check_run_id=job_id,
        sha=sha,
        immutable=repo.immutable,
        reusable=v.reusable,
        template=repo.template,
    )
    now = int(time.time())
    content = {
        **claims(run),
        "job_workflow_sha": sha if v.reusable is None else "c" * 40,
        "runner_environment": v.runner,
        "aud": v.audience,
        "iat": now,
        "nbf": now,
        "exp": now + 300,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(
        content | {"iss": key.issuer},
        key.private,
        algorithm="RS256",
        headers={"kid": key.kid},
    )


@dataclass(frozen=True)
class _Key:
    issuer: str
    private: Any
    kid: str


def _emulator_routes(app: FastAPI, state: State, key: _Key) -> None:
    @app.post("/emulator/run")
    def new_run(v: RunRequest) -> dict[str, object]:
        job_id = next(state.counter)
        run_id = job_id * 10
        sha = secrets.token_hex(20)
        started = datetime.now(UTC) - timedelta(minutes=v.started_minutes_ago)
        state.jobs[job_id] = _Job(v.repo, run_id, v.run_attempt, sha, v.status, started)
        state.reviews[run_id] = [(b, v.environment or "") for b in v.approvals]
        if v.access is not None:
            state.commits[(v.repo, sha)] = v.access
        token = _token(state, v, job_id, sha, key)
        return {"token": token, "run_id": run_id, "check_run_id": job_id, "sha": sha}


def _github_routes(app: FastAPI, state: State) -> None:
    @app.get("/repos/{org}/{name}")
    def repo(org: str, name: str) -> dict[str, object]:
        r = state.repo(org, name)
        return {"full_name": r.name, "id": r.id, "default_branch": r.default_branch}

    @app.get("/repos/{org}/{name}/actions/jobs/{job_id}")
    def job(org: str, name: str, job_id: int) -> dict[str, object]:
        j = state.jobs.get(job_id)
        if j is None or j.repo != f"{org}/{name}":
            raise HTTPException(404, "Not Found")
        return {
            "id": job_id,
            "run_id": j.run_id,
            "run_attempt": j.run_attempt,
            "head_sha": j.sha,
            "status": j.status,
            "started_at": j.started.isoformat().replace("+00:00", "Z"),
        }

    @app.get("/repos/{org}/{name}/actions/runs/{run_id}/approvals")
    def approvals(org: str, name: str, run_id: int) -> list[dict[str, object]]:
        state.repo(org, name)
        return [
            {
                "state": b.state,
                "environments": [{"name": environment}],
                "user": {"login": b.login, "id": b.id, "type": b.kind},
            }
            for b, environment in state.reviews.get(run_id, [])
        ]


def _environment_routes(app: FastAPI, state: State) -> None:
    @app.get("/repos/{org}/{name}/environments/{environment}")
    def environment(org: str, name: str, environment: str) -> dict[str, object]:
        o = state.repo(org, name).environment(environment)
        if o is None:
            raise HTTPException(404, "Not Found")
        return _environment(o)

    @app.get("/repos/{org}/{name}/environments/{environment}/deployment-branch-policies")
    def branches(org: str, name: str, environment: str) -> dict[str, object]:
        o = state.repo(org, name).environment(environment)
        if o is None:
            raise HTTPException(404, "Not Found")
        return {"branch_policies": [{"name": b, "type": "branch"} for b in o.branches]}

    @app.get("/repos/{org}/{name}/contents/{path:path}")
    def content(org: str, name: str, path: str, ref: str = "") -> PlainTextResponse:
        state.repo(org, name)
        text = state.commits.get((f"{org}/{name}", ref))
        file = state.access_directory / f"{name}.yaml"
        if text is None and path == ".github/access.yaml" and file.is_file():
            text = file.read_text(encoding="utf-8")
        if text is None:
            raise HTTPException(404, "Not Found")
        return PlainTextResponse(text)


def create_app(issuer: str, tenant_directory: Path, *, remediated: bool = True) -> FastAPI:
    """Build the emulator with a new key pair per start."""
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key = _Key(issuer, private, uuid.uuid4().hex)
    public = jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key(), as_dict=True)
    tenant = model.load(tenant_directory)
    state = State(remediation.apply(tenant) if remediated else tenant, tenant_directory / "access")
    app = FastAPI(title="github-emulator")
    app.state.state = state

    @app.get("/.well-known/openid-configuration")
    def configuration() -> dict[str, object]:
        return {
            "issuer": issuer,
            "jwks_uri": f"{issuer}/.well-known/jwks",
            "id_token_signing_alg_values_supported": ["RS256"],
        }

    @app.get("/.well-known/jwks")
    def jwks() -> dict[str, object]:
        return {"keys": [{**public, "kid": key.kid, "use": "sig", "alg": "RS256"}]}

    @app.get("/health")
    def healthy(_: Request) -> dict[str, str]:
        return {"status": "ok"}

    _emulator_routes(app, state, key)
    _github_routes(app, state)
    _environment_routes(app, state)
    return app


def main() -> None:
    """Start the emulator on port 8000."""
    issuer = os.environ.get("GITHUB_ISSUER", "http://github:8000")
    tenant_directory = Path(os.environ.get("GITHUB_TENANT", "examples/lindevoort"))
    remediated = os.environ.get("GITHUB_REMEDIATED", "1") != "0"
    app = create_app(issuer, tenant_directory, remediated=remediated)
    uvicorn.run(app, host="0.0.0.0", port=8000)  # noqa: S104
