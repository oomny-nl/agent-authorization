"""Flexible federation expressions and GitHub subjects."""

from dataclasses import replace

import pytest

from authorization import expression
from authorization.github import Run, claims, subject, workflow_path

PR = Run("o/r", 7, 42, "pull_request", "refs/pull/1/merge")
MAIN = Run("o/r", 7, 42, "push", "refs/heads/main")


def test_parse_and_with_doubled_quote() -> None:
    parts = expression.parse("claims['sub'] eq 'a''b' and claims['repository_id'] eq '7'")
    assert [(d.claim, d.operator, d.value) for d in parts] == [
        ("sub", "eq", "a'b"),
        ("repository_id", "eq", "7"),
    ]


@pytest.mark.parametrize(
    "text",
    ["claims['sub'] eq", "claims['sub'] eq 'x' or claims['a'] eq 'y'", "sub eq 'x'"],
)
def test_invalid_expression(text: str) -> None:
    with pytest.raises(expression.ExpressionError):
        expression.parse(text)


@pytest.mark.parametrize(
    ("wildcards", "text", "matches"),
    [
        ("repo:o/*", "repo:o/r:pull_request", True),
        ("repo:o/?:ref:*", "repo:o/r:ref:refs/heads/x", True),
        ("repo:o/?", "repo:o/rr", False),
        ("repo:o.r", "repo:oxr", False),
    ],
)
def test_wildcards(wildcards: str, text: str, matches: bool) -> None:
    assert bool(expression.pattern(wildcards).fullmatch(text)) is matches


def test_expression_against_claims() -> None:
    text = "claims['sub'] matches 'repo:o/*' and claims['repository_owner_id'] eq '42'"
    assert expression.matches(text, claims(PR))
    assert not expression.matches(text, claims(Run("o/r", 7, 43, "push", "refs/heads/main")))
    assert expression.claims_in(text) == {"sub", "repository_owner_id"}


@pytest.mark.parametrize(
    ("run", "expected"),
    [
        (PR, "repo:o/r:pull_request"),
        (replace(PR, environment="p"), "repo:o/r:environment:p"),
        (MAIN, "repo:o/r:ref:refs/heads/main"),
        (replace(MAIN, immutable=True), "repo:o@42/r@7:ref:refs/heads/main"),
    ],
)
def test_subject(run: Run, expected: str) -> None:
    assert subject(run) == expected


def test_claims_without_and_with_environment() -> None:
    assert "environment" not in claims(PR)
    extended = claims(Run("o/r", 7, 42, "push", "refs/heads/main", environment="p"))
    assert extended["environment"] == "p"
    assert extended["repository_id"] == "7"
    assert extended["job_workflow_ref"] == "o/r/.github/workflows/deploy.yml@refs/heads/main"


def test_workflow_path() -> None:
    assert workflow_path("o/r/.github/workflows/x.yml@refs/heads/main") == (
        ".github/workflows/x.yml",
        "refs/heads/main",
    )
