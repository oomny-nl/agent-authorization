"""Read workflow files: which identity logs in under which trigger and environment?

The remediation plan needs this to know whether a PR federation can be removed safely (group A) or
whether a PR workflow still relies on it (group B). In addition `contract_errors` checks the
central deploy workflow against the contract from DESIGN.md (rule M15).
"""

import json
import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import yaml

from authorization.model import Repo

_REFERENCE = re.compile(r"\$\{\{\s*(?:vars|secrets)\.(?P<name>[A-Za-z0-9_]+)\s*\}\}")
_CLIENT_ID_VARIABLES = ("AZURE_CLIENT_ID", "ARM_CLIENT_ID")
_DEBUG_VARIABLES = ("TF_LOG", "TF_LOG_PROVIDER", "TF_LOG_CORE")
_DEBUG_LEVELS = frozenset({"debug", "trace"})
_LIST_TERM = re.compile(
    r"contains\(\s*fromJSON\('(?P<list>\[[^\]']*\])'\)\s*,\s*(?P<what>[\w.]+)\s*\)"
)
_PINNED = re.compile(r"[^@\s]+@[0-9a-f]{40}")
_CALL = re.compile(r"[^/\s]+/[^/\s]+/\.github/workflows/[^@\s]+@\S+")
CONCURRENCY = "deploy-${{ github.repository }}-${{ inputs.environment }}"
CLIENT_ID_FROM_BROKER = "${{ steps.lease.outputs.client-id }}"


@dataclass(frozen=True)
class Usage:
    """A job that logs in to Azure as an identity."""

    repo: str
    workflow: str
    job: str
    triggers: frozenset[str]
    environment: str | None
    client_id: str


@dataclass(frozen=True)
class DebugLog:
    """A place where debug logging is on that can put tokens and secrets in the logs."""

    repo: str
    workflow: str
    place: str
    variable: str
    value: str


def _load(repo: Repo, path: str) -> dict[Any, Any]:
    """GitHub does not start invalid YAML; the scan skips such a workflow and reports it."""
    try:
        data = yaml.safe_load(repo.workflows[path])
    except yaml.YAMLError as error:
        logging.getLogger("authorization").warning(
            "Workflow %s in %s skipped: %s", path, repo.name, error
        )
        return {}
    return data if isinstance(data, dict) else {}


def triggers(workflow: dict[Any, Any]) -> frozenset[str]:
    """The events under `on:` (PyYAML reads the key `on` as True)."""
    enabled = workflow.get("on", workflow.get(True, {}))
    if isinstance(enabled, str):
        return frozenset({enabled})
    return frozenset(str(t) for t in enabled)


def _resolve(value: object, repo: Repo) -> str | None:
    if value is None:
        return None
    text = str(value)
    match = _REFERENCE.fullmatch(text.strip())
    if match:
        return repo.variables.get(match["name"], text)
    return text


def _environment(job: dict[str, Any]) -> str | None:
    environment = job.get("environment")
    if isinstance(environment, dict):
        return environment.get("name")
    return environment


def _client_id(workflow: dict[Any, Any], job: dict[str, Any], repo: Repo) -> str | None:
    for step in job.get("steps", []):
        if str(step.get("uses", "")).startswith("azure/login"):
            found = _resolve((step.get("with") or {}).get("client-id"), repo)
            if found:
                return found
    for source in (job.get("env") or {}, workflow.get("env") or {}):
        for variable in _CLIENT_ID_VARIABLES:
            if variable in source:
                return _resolve(source[variable], repo)
    return None


def usage(repo: Repo) -> list[Usage]:
    """All jobs in the repo that log in as an identity."""
    result = []
    for path in repo.workflows:
        workflow = _load(repo, path)
        events = triggers(workflow)
        for name, job in (workflow.get("jobs") or {}).items():
            client_id = _client_id(workflow, job, repo)
            if client_id:
                result.append(Usage(repo.name, path, name, events, _environment(job), client_id))
    return result


def debug_logging(repo: Repo) -> list[DebugLog]:
    """All places with TF_LOG or TF_LOG_PROVIDER on DEBUG or TRACE, or ACTIONS_STEP_DEBUG."""
    result = []
    for path in repo.workflows:
        workflow = _load(repo, path)
        places: list[tuple[str, dict[str, Any]]] = [("workflow", workflow.get("env") or {})]
        for name, job in (workflow.get("jobs") or {}).items():
            places.append((f"job {name}", job.get("env") or {}))
            for index, step in enumerate(job.get("steps", []), start=1):
                places.append((f"job {name}, step {index}", step.get("env") or {}))
        for place, environment in places:
            for variable, value in environment.items():
                if _is_debug(variable, value):
                    result.append(DebugLog(repo.name, path, place, variable, str(value)))
    return result


def _is_debug(variable: str, value: object) -> bool:
    if variable in _DEBUG_VARIABLES:
        return str(value).lower() in _DEBUG_LEVELS
    return variable == "ACTIONS_STEP_DEBUG" and str(value).lower() == "true"


@dataclass(frozen=True)
class Reusable:
    """A reusable workflow (`on: workflow_call`) and the gate at job level."""

    path: str
    environments: tuple[str, ...]
    main_only: bool
    # Does the job have an environment? Without `environments` the caller then picks any name.
    with_environment: bool = True


def _free(text: str) -> set[int] | None:
    """Positions outside quotes and parentheses; None if quotes or parentheses do not close."""
    free, depth, quote = set(), 0, False
    for i, char in enumerate(text):
        if char == "'":
            quote = not quote
        elif not quote and char in "()":
            depth += 1 if char == "(" else -1
            if depth < 0:
                return None
        elif not quote and depth == 0:
            free.add(i)
    return None if quote or depth else free


def _terms(text: str) -> list[str] | None:
    """The terms of a `&&` chain at the top level; None for `||` or a broken expression.

    Parentheses and quotes count, so that `true || a && b` (`||` binds weaker) and `!(a) && b` do
    not pass as `a && b`.
    """
    free = _free(text)
    if free is None:
        return None
    terms, begin, i = [], 0, 0
    while i < len(text) - 1:
        if {i, i + 1} <= free and text[i : i + 2] in ("||", "&&"):
            if text[i] == "|":
                return None
            terms.append(text[begin:i])
            begin = i = i + 2
        else:
            i += 1
    return [_without_parentheses(t.strip()) for t in [*terms, text[begin:]]]


def _enclosed(term: str) -> bool:
    """Is the whole term inside one pair of parentheses, like `(a)` but not `(a) && (b)`?"""
    if not (term.startswith("(") and term.endswith(")")):
        return False
    depth, quote = 0, False
    for i, char in enumerate(term):
        if char == "'":
            quote = not quote
        elif not quote and char in "()":
            depth += 1 if char == "(" else -1
            if depth == 0 and i < len(term) - 1:
                return False
    return True


def _without_parentheses(term: str) -> str:
    while _enclosed(term):
        term = term[1:-1].strip()
    return term


def _job_condition(job: dict[str, Any]) -> tuple[bool, tuple[str, ...]]:
    """Parse the `if` of the contract: only main with push/dispatch, and which environments.

    The `if` must be a `&&` chain in which the ref check and the event check are each a term of
    their own; every other term can only restrict the chain further. A `||`, a `!` or another form
    at the top level fails the contract.
    """
    text = " ".join(str(job.get("if", "")).split())
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2].strip()
    terms = _terms(text) or []
    lists: dict[str, tuple[str, ...]] = {}
    for term in terms:
        match = _LIST_TERM.fullmatch(term)
        if match:
            lists[match["what"]] = tuple(json.loads(match["list"]))
    events = lists.get("github.event_name")
    main_only = (
        "github.ref == 'refs/heads/main'" in terms
        and events is not None
        and set(events) <= {"push", "workflow_dispatch"}
    )
    return main_only, lists.get("inputs.environment", ())


def _is_reusable(workflow: dict[Any, Any]) -> bool:
    enabled = workflow.get("on", workflow.get(True, {}))
    return isinstance(enabled, dict) and "workflow_call" in enabled


def reusable(repo: Repo) -> list[Reusable]:
    """The reusable workflows in a repo, with their environments and job gate."""
    result = []
    for path in repo.workflows:
        workflow = _load(repo, path)
        if not _is_reusable(workflow):
            continue
        for job in (workflow.get("jobs") or {}).values():
            main_only, environments = _job_condition(job)
            fixed = _environment(job)
            if fixed and "${{" not in fixed:
                environments = (fixed,)
            result.append(Reusable(path, environments, main_only, fixed is not None))
    return result


def calls(repo: Repo) -> list[tuple[str, str]]:
    """Jobs that call a reusable workflow from another repo: (workflow, uses)."""
    return [
        (path, str(job["uses"]))
        for path in repo.workflows
        for job in (_load(repo, path).get("jobs") or {}).values()
        if _CALL.fullmatch(str(job.get("uses", "")))
    ]


def dispatchable(repo: Repo, target: str) -> list[tuple[str, str]]:
    """Workflows that call `target` (`org/repo/path`) and themselves start with workflow_dispatch.

    Every writer starts such a workflow on the default branch, without a new review. Returns
    (workflow, ref) with the ref as the caller names it in `uses`.
    """
    return sorted(
        {
            (path, uses.split("@", 1)[1])
            for path, uses in calls(repo)
            if uses.split("@", 1)[0] == target
            and "workflow_dispatch" in triggers(_load(repo, path))
        }
    )


def full_refs(ref: str) -> tuple[str, ...]:
    """The `job_workflow_ref` refs that a `uses` ref can result in.

    A sha or a full ref stays as it is; a short name can be a branch or a tag, so both.
    """
    if ref.startswith("refs/") or re.fullmatch(r"[0-9a-f]{40}", ref):
        return (ref,)
    return (f"refs/heads/{ref}", f"refs/tags/{ref}")


def _requests_token(workflow: dict[Any, Any], job: dict[str, Any]) -> bool:
    for rights in (job.get("permissions"), workflow.get("permissions")):
        if rights == "write-all" or (
            isinstance(rights, dict) and rights.get("id-token") == "write"
        ):
            return True
    return False


def without_login(repo: Repo) -> list[str]:
    """Jobs with `id-token: write` without a traceable Azure login: usage cannot be ruled out.

    A client ID from a secret or an unknown variable cannot be linked to an identity; such a job
    can use any identity.
    """
    result = []
    for path in repo.workflows:
        workflow = _load(repo, path)
        for name, job in (workflow.get("jobs") or {}).items():
            client_id = _client_id(workflow, job, repo)
            recognized = (client_id and "${{" not in client_id) or "uses" in job
            if _requests_token(workflow, job) and not recognized:
                result.append(f"{path} (job {name})")
    return result


def unreadable(repo: Repo) -> list[str]:
    """Workflows that are not valid YAML; the scan cannot judge them."""
    result = []
    for path, text in repo.workflows.items():
        try:
            yaml.safe_load(text)
        except yaml.YAMLError:
            result.append(path)
    return result


def _step_errors(steps: list[dict[str, Any]]) -> list[str]:
    errors = []
    ids = [str(s.get("id", "")) for s in steps]
    uses_ = [str(s.get("uses", "")) for s in steps]
    if not ids or ids[0] != "lease":
        errors.append("the first step must be the lease (id: lease)")
    login = next((i for i, u in enumerate(uses_) if u.startswith("azure/login")), None)
    if login is None or (steps[login].get("with") or {}).get("client-id") != CLIENT_ID_FROM_BROKER:
        errors.append("azure/login must use the client-id from the broker's response")
    checkout = next((i for i, u in enumerate(uses_) if u.startswith("actions/checkout")), None)
    if checkout is not None and (
        login is None
        or checkout < login
        or (steps[checkout].get("with") or {}).get("ref") != "${{ github.sha }}"
    ):
        errors.append("actions/checkout only after the login, on ${{ github.sha }}")
    errors += [
        f"{u} is not pinned to a commit sha" for u in uses_ if u and not _PINNED.fullmatch(u)
    ]
    if not any(
        s.get("id") == "revoke" and str(s.get("if", "")).startswith("always()") for s in steps
    ):
        errors.append("missing step `revoke` with `if: always() ...`")
    return errors


def contract_errors(repo: Repo, path: str) -> list[str]:
    """Does this reusable deploy workflow depart from the contract (M15)? Empty list = complies."""
    workflow = _load(repo, path)
    if not _is_reusable(workflow):
        return ["not a reusable workflow (on: workflow_call)"]
    enabled = workflow.get("on", workflow.get(True, {}))
    errors = []
    input_data = set((enabled.get("workflow_call") or {}).get("inputs") or {})
    if input_data != {"environment"}:
        errors.append(f"the only input must be `environment`, not {sorted(input_data)}")
    jobs = list((workflow.get("jobs") or {}).values())
    if len(jobs) != 1:
        return [*errors, "exactly one job (one grant per run and environment)"]
    job = jobs[0]
    main_only, environments = _job_condition(job)
    if not main_only or not environments:
        errors.append("the job `if` must enforce main, push/workflow_dispatch and the environments")
    if _environment(job) != "${{ inputs.environment }}":
        errors.append("environment on the job must be `${{ inputs.environment }}`")
    concurrency = job.get("concurrency") or workflow.get("concurrency") or {}
    if (
        not isinstance(concurrency, dict)
        or concurrency.get("group") != CONCURRENCY
        or (concurrency.get("cancel-in-progress") is not False)
    ):
        errors.append(f"concurrency must be `{CONCURRENCY}`, without cancelling")
    if "continue-on-error" in job or any("continue-on-error" in s for s in job.get("steps", [])):
        errors.append("continue-on-error is not allowed")
    return errors + _step_errors(job.get("steps", []))


def central(repos: Iterable[Repo]) -> str | None:
    """The `job_workflow_ref` of the central deploy workflow: reusable and without contract errors.

    Two candidates is not a choice the scan may make; then this function returns None.
    """
    candidates = [
        f"{repo.name}/{path}@refs/heads/{repo.default_branch}"
        for repo in repos
        for path in repo.workflows
        if _is_reusable(_load(repo, path)) and not contract_errors(repo, path)
    ]
    return candidates[0] if len(candidates) == 1 else None
