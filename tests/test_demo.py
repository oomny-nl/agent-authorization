"""The complete demo in one process and two languages, with the same checks as `make demo`."""

import ast
import inspect
from pathlib import Path
from string import Formatter

import pytest

from authorization import demo, demo_nl, model, remediation, report
from tests.chain import build
from tests.conftest import LINDEVOORT


@pytest.mark.parametrize(
    ("language", "closing"),
    [
        ("en", "Every scenario gave the outcome from the design."),
        ("nl", "Alle scenario's gaven de uitkomst uit het ontwerp."),
    ],
)
def test_demo_gives_the_outcomes_from_the_design(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    language: str,
    closing: str,
) -> None:
    monkeypatch.setattr(demo, "LANGUAGE", language)
    chain = build(LINDEVOORT, tmp_path / "register.sqlite")
    stage = demo.Stage(
        model.load(LINDEVOORT), chain.policy, chain.github, chain.broker, chain.azure
    )
    demo.EVIDENCE.clear()
    demo.play(stage)
    assert [b.scenario.split()[0] for b in demo.EVIDENCE] == [str(n) for n in range(1, 9)]
    assert closing in capsys.readouterr().out


def test_demo_stops_at_a_mismatch() -> None:
    with pytest.raises(demo.DemoMismatchError):
        demo.prove("x", "expected", "seen", holds=False)


def test_demo_refuses_an_unknown_language(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(demo, "LANGUAGE", "de")
    with pytest.raises(SystemExit, match="LANGUAGE=en or LANGUAGE=nl"):
        demo.main()


def _templates() -> set[str]:
    """Every literal text that the demo translates, plus the lists it takes from elsewhere."""
    calls = [
        node.args[0]
        for node in ast.walk(ast.parse(inspect.getsource(demo)))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "_t"
    ]
    literal = {a.value for a in calls if isinstance(a, ast.Constant) and isinstance(a.value, str)}
    return literal | set(remediation.GROUPS.values()) | set(report.TARGET_PATTERN)


def _fields(text: str) -> set[str]:
    return {name for _, name, _, _ in Formatter().parse(text) if name}


def test_every_text_has_a_dutch_translation() -> None:
    # The outcome of the ABAC check goes through `_t` as a variable.
    assert _templates() | {"granted", "denied"} == set(demo_nl.TEXTS)
    for english, dutch in demo_nl.TEXTS.items():
        assert _fields(english) == _fields(dutch), english
