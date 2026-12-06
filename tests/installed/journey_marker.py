"""The `journey` marker: how a test of the installed product says which journey of `journeys.yaml` it runs.

`@pytest.mark.journey("<id>", differs="<how the test differs from a person's journey, with its issue>")`, once per
journey the test runs. Collection fails, before any test runs, on a marker whose id the table does not hold or that has
no `differs`. When a marked test passes, each marker is written into the JUnit file as a `journey` property holding
`{"id", "differs"}`; `cargo xtask verify-journeys` builds each platform's journeys from those.

Both installed lanes load it from their `conftest.py` (`pytest_plugins`).
"""

import json
import subprocess
from collections.abc import Generator
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
MARKER = "journey"


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        f"{MARKER}(id, differs): runs the journey `id` of tests/installed/journeys.yaml; `differs` says how the test "
        "differs from a person's journey",
    )


def _journey_ids() -> set[str]:
    """The table's ids, from the reader `verify-journeys` uses (`cargo xtask journey-ids`)."""
    # Only stdout is captured, so that cargo's and xtask's errors reach the console when collection fails.
    out = subprocess.run(
        ["cargo", "xtask", "journey-ids"], cwd=REPO_ROOT, stdout=subprocess.PIPE, text=True, check=True
    )
    return set(json.loads(out.stdout))


def _problem(marker: pytest.Mark, ids: set[str]) -> str | None:
    """What is wrong with one `journey` marker, or None."""
    if len(marker.args) != 1 or not isinstance(marker.args[0], str):
        return f"takes one journey id, got {marker.args!r}"
    if "differs" not in marker.kwargs:
        return 'has no `differs`: say how the test differs from a person\'s journey, or `differs=""` when nothing does'
    if set(marker.kwargs) != {"differs"} or not isinstance(marker.kwargs["differs"], str):
        return f"takes `differs` text and nothing else, got {marker.kwargs!r}"
    if marker.args[0] not in ids:
        return f"names `{marker.args[0]}`, which tests/installed/journeys.yaml does not hold"
    return None


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Refuse a wrong marker on any collected test, selected or not."""
    marked = [(item, marker) for item in items for marker in item.iter_markers(MARKER)]
    if not marked:
        return
    ids = _journey_ids()
    problems = [
        f"{item.nodeid}: the `{MARKER}` marker {problem}"
        for item, marker in marked
        if (problem := _problem(marker, ids)) is not None
    ]
    if problems:
        raise pytest.UsageError("\n".join(problems))


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item, call: pytest.CallInfo[None]
) -> Generator[None, pytest.TestReport, pytest.TestReport]:
    # The JUnit writer reads the properties from the teardown report, which copies `item.user_properties`. A teardown
    # that raises still leaves them in the file, beside its `<error>`.
    report: pytest.TestReport = yield
    if report.when == "call" and report.passed and not hasattr(report, "wasxfail"):
        for marker in item.iter_markers(MARKER):
            value = json.dumps({"id": marker.args[0], "differs": marker.kwargs["differs"]})
            item.user_properties.append((MARKER, value))
    return report
