"""`.github/access.yaml`: what a team requests for its deployment.

The broker reads this file at the commit of the run (`head_sha` of the job), not from a branch that
can change later. Because the environment only admits the default branch and the job has been
approved, that commit went through review. The central policy remains the upper bound: a request
can never get more than the registration of the repo and environment allows.
"""

from dataclasses import dataclass
from typing import Any

import yaml

from authorization.model import canonical

PATH = ".github/access.yaml"


class AccessFileError(ValueError):
    """access.yaml is invalid."""


@dataclass(frozen=True)
class AccessRequest:
    """A named request: for which environment which roles on which scopes, and for how long."""

    name: str
    environment: str
    roles: tuple[tuple[str, str], ...]
    duration_minutes: int


def _request(name: str, d: dict[str, Any]) -> AccessRequest:
    roles = tuple((str(r["role"]), str(r["scope"])) for r in d["roles"])
    for _, scope in roles:
        if not canonical(scope):
            raise ValueError(f"request {name}: scope {scope!r} is not a canonical ARM resource ID")
    return AccessRequest(
        name=name,
        environment=str(d["environment"]),
        roles=roles,
        duration_minutes=int(d.get("duration_minutes", 30)),
    )


def parse(text: str) -> dict[str, AccessRequest]:
    """Parse access.yaml.

    Raises:
        AccessFileError: if the file is not valid YAML or misses a required field.
    """
    try:
        d = yaml.safe_load(text) or {}
        return {name: _request(name, a) for name, a in (d.get("requests") or {}).items()}
    except (yaml.YAMLError, KeyError, TypeError, AttributeError, ValueError) as error:
        raise AccessFileError(f"{PATH} is invalid: {error}") from error
