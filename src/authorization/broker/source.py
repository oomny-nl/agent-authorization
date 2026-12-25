"""What the broker fetches from GitHub about the job that asks for rights.

Everything comes from the GitHub REST API, with a token of a GitHub App that may only read
(Actions, Contents, Environments, Metadata). In the demo the same client talks to the
github-emulator.

Sources (docs.github.com, REST): `GET /repos/{r}/actions/jobs/{job_id}`,
`GET /repos/{r}/actions/runs/{run_id}/approvals`, `GET /repos/{r}/environments/{name}`,
`GET /repos/{r}/environments/{name}/deployment-branch-policies`, `GET /repos/{r}` and
`GET /repos/{r}/contents/{path}?ref=<sha>`.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

import httpx

from authorization.broker.access import PATH
from authorization.model import PROTECTED_BRANCHES


class SourceError(RuntimeError):
    """GitHub is unreachable or gave an unexpected response; the broker then denies."""


@dataclass(frozen=True)
class Job:
    """The job from `actions/jobs/{check_run_id}`."""

    run_id: int
    run_attempt: int
    head_sha: str
    status: str
    started_at: datetime


@dataclass(frozen=True)
class Approval:
    """One review of a deployment from `runs/{id}/approvals`."""

    state: str
    environments: tuple[str, ...]
    login: str
    user_id: int
    kind: str


@dataclass(frozen=True)
class Protection:
    """The current protection of an environment.

    `branches` is None without a deployment branch policy (every branch is allowed). With
    `protected_branches` it contains `<protected branches>`: that may be more than the default
    branch, so the broker only accepts a custom policy with exactly the default branch.
    """

    reviewers: int
    prevent_self_review: bool
    admins_bypass: bool
    branches: tuple[str, ...] | None


class Source(Protocol):
    """Everything the broker needs to know from GitHub."""

    def job(self, repo: str, check_run_id: int) -> Job:
        """The job in which the token was issued."""
        ...

    def approvals(self, repo: str, run_id: int) -> list[Approval]:
        """All reviews of deployments in this run."""
        ...

    def protection(self, repo: str, environment: str) -> Protection | None:
        """The protection of the environment, or None if it does not exist."""
        ...

    def default_branch(self, repo: str) -> str:
        """The current default branch of the repo."""
        ...

    def access(self, repo: str, sha: str) -> str:
        """The content of access.yaml at this commit; empty if the file is not there."""
        ...


def _time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class GitHubSource:
    """Source through the GitHub REST API (or the github-emulator, with the same paths)."""

    def __init__(self, client: httpx.Client) -> None:
        self._client = client

    def _get(self, path: str, accept: str = "application/vnd.github+json") -> httpx.Response:
        try:
            response = self._client.get(path, headers={"Accept": accept})
        except httpx.HTTPError as error:
            raise SourceError(f"GitHub unreachable at {path}: {error}") from error
        if response.status_code >= 500:
            raise SourceError(f"GitHub returned {response.status_code} on {path}; try again.")
        return response

    def _json(self, path: str) -> Any:
        response = self._get(path)
        if response.status_code != 200:
            raise SourceError(
                f"GitHub returned {response.status_code} on {path}; "
                "does the App have read access to the repo?"
            )
        return response.json()

    def job(self, repo: str, check_run_id: int) -> Job:
        d = self._json(f"/repos/{repo}/actions/jobs/{check_run_id}")
        return Job(
            int(d["run_id"]),
            int(d["run_attempt"]),
            str(d["head_sha"]),
            str(d["status"]),
            _time(d["started_at"]),
        )

    def approvals(self, repo: str, run_id: int) -> list[Approval]:
        return [
            Approval(
                str(g["state"]),
                tuple(str(o["name"]) for o in g.get("environments") or []),
                str(g["user"]["login"]),
                int(g["user"]["id"]),
                str(g["user"].get("type", "")),
            )
            for g in self._json(f"/repos/{repo}/actions/runs/{run_id}/approvals")
        ]

    def protection(self, repo: str, environment: str) -> Protection | None:
        response = self._get(f"/repos/{repo}/environments/{environment}")
        if response.status_code == 404:
            return None
        if response.status_code != 200:
            raise SourceError(
                f"Environment {environment} of {repo} returned {response.status_code}."
            )
        d = response.json()
        rule = next(
            (r for r in d.get("protection_rules") or [] if r.get("type") == "required_reviewers"),
            {},
        )
        return Protection(
            reviewers=len(rule.get("reviewers") or []),
            prevent_self_review=bool(rule.get("prevent_self_review", False)),
            admins_bypass=bool(d.get("can_admins_bypass", True)),
            branches=self._branches(repo, environment, d.get("deployment_branch_policy")),
        )

    def _branches(self, repo: str, environment: str, policy: Any) -> tuple[str, ...] | None:
        if policy is None:
            return None
        if policy.get("protected_branches"):
            return (PROTECTED_BRANCHES,)
        d = self._json(f"/repos/{repo}/environments/{environment}/deployment-branch-policies")
        # A tag policy counts as `tag:<name>`: then the policy is not exactly the default branch.
        return tuple(
            f"tag:{p['name']}" if p.get("type") == "tag" else str(p["name"])
            for p in d.get("branch_policies", [])
        )

    def default_branch(self, repo: str) -> str:
        return str(self._json(f"/repos/{repo}")["default_branch"])

    def access(self, repo: str, sha: str) -> str:
        response = self._get(
            f"/repos/{repo}/contents/{PATH}?ref={sha}", "application/vnd.github.raw+json"
        )
        if response.status_code == 404:
            return ""
        if response.status_code != 200:
            raise SourceError(f"{PATH} of {repo} at {sha} returned {response.status_code}.")
        return response.text
