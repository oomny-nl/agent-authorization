"""Integration tests against the chain in compose: emulators, broker and cleaner, over HTTP.

Run them with `make integration`; without BROKER_URL they are skipped.
"""

import os

import httpx
import pytest

from authorization import central_policy, demo, model
from tests.conftest import LINDEVOORT


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Skip the integration tests if the chain is not running."""
    if os.environ.get("BROKER_URL"):
        return
    skip_marker = pytest.mark.skip(reason="BROKER_URL is missing; run make integration")
    for item in items:
        if "integration" in item.keywords:
            item.add_marker(skip_marker)


def _client(variable: str) -> httpx.Client:
    return httpx.Client(base_url=os.environ.get(variable, ""), timeout=10)


@pytest.fixture
def stage() -> demo.Stage:
    """The same stage as the demo, against the services from the environment."""
    return demo.Stage(
        model.load(LINDEVOORT),
        central_policy.load(LINDEVOORT / "policy.yaml"),
        _client("GITHUB_URL"),
        _client("BROKER_URL"),
        _client("AZURE_URL"),
    )
