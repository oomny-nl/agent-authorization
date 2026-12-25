"""GitHub Actions OIDC: subjects and claims the way GitHub issues them.

Source: docs.github.com, OpenID Connect reference, and a measurement with a real token
(21-10-2026). A job with an environment always gets the environment subject, also for a
pull_request event. Only without an environment does a PR get the subject `pull_request`. Repos
created or renamed after 15-07-2026 get the immutable format
`repo:<org>@<org-id>/<repo>@<repo-id>`. `job_workflow_ref` is in every token: in an ordinary job it
equals `workflow_ref`, in a job of a reusable workflow it is the path of that workflow with the ref
under which it was called.
"""

from dataclasses import dataclass

ISSUER = "https://token.actions.githubusercontent.com"
PR_EVENTS = frozenset({"pull_request", "pull_request_target"})
# The subject template that the platform sets per repo (REST: actions/oidc/customization/sub).
CENTRAL_TEMPLATE = ("repo", "context", "job_workflow_ref")


@dataclass(frozen=True)
class Run:
    """A job in a workflow run, with exactly the data that ends up in the OIDC token."""

    repo: str
    repo_id: int
    owner_id: int
    event: str
    ref: str
    workflow: str = ".github/workflows/deploy.yml"
    environment: str | None = None
    actor: str = "developer"
    actor_id: int = 1001
    run_id: int = 1
    run_attempt: int = 1
    check_run_id: int = 1
    sha: str = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
    immutable: bool = False
    # `org/repo/.github/workflows/x.yml@ref` if this job runs in a reusable workflow.
    reusable: str | None = None
    template: tuple[str, ...] | None = None

    @property
    def workflow_ref(self) -> str:
        """The workflow that started the run, with the ref of the run."""
        return f"{self.repo}/{self.workflow}@{self.ref}"

    @property
    def job_workflow_ref(self) -> str:
        """The workflow that contains this job."""
        return self.reusable or self.workflow_ref


def _repo_part(run: Run) -> str:
    org, name = run.repo.split("/", 1)
    if run.immutable:
        return f"repo:{org}@{run.owner_id}/{name}@{run.repo_id}"
    return f"repo:{run.repo}"


def _context(run: Run) -> str:
    if run.environment:
        return f"environment:{run.environment}"
    if run.event in PR_EVENTS:
        return "pull_request"
    return f"ref:{run.ref}"


def subject(run: Run) -> str:
    """The `sub` claim of this job's token."""
    if run.template is None:
        return f"{_repo_part(run)}:{_context(run)}"
    parts = {
        "repo": _repo_part(run),
        "context": _context(run),
        "job_workflow_ref": f"job_workflow_ref:{run.job_workflow_ref}",
    }
    return ":".join(parts[key] for key in run.template)


def claims(run: Run) -> dict[str, object]:
    """The claims of the token, without iss, aud, iat and exp."""
    data: dict[str, object] = {
        "sub": subject(run),
        "repository": run.repo,
        "repository_id": str(run.repo_id),
        "repository_owner": run.repo.split("/", 1)[0],
        "repository_owner_id": str(run.owner_id),
        "event_name": run.event,
        "ref": run.ref,
        "ref_type": "tag" if run.ref.startswith("refs/tags/") else "branch",
        "sha": run.sha,
        "workflow_ref": run.workflow_ref,
        "job_workflow_ref": run.job_workflow_ref,
        "actor": run.actor,
        "actor_id": str(run.actor_id),
        "run_id": str(run.run_id),
        "run_attempt": str(run.run_attempt),
        "check_run_id": str(run.check_run_id),
        "runner_environment": "github-hosted",
    }
    if run.environment:
        data["environment"] = run.environment
    return data


def workflow_path(workflow_ref: str) -> tuple[str, str]:
    """Split `org/repo/.github/workflows/x.yml@refs/heads/main` into path and ref."""
    path, _, ref = workflow_ref.partition("@")
    _, _, in_repo = path.partition("/")
    _, _, in_repo = in_repo.partition("/")
    return in_repo, ref
