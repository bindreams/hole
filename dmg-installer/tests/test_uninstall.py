"""Uninstall Helper leaves nothing of the bridge, and the person's next page loads directly, whether or not they were
connected when they chose it.

The app's Uninstall Helper runs `hole bridge uninstall` as root through osascript's password prompt; here it runs under
`sudo`. Each case installs the bridge for itself. The service's log and state folders stay by design.
"""

from collections.abc import Iterator
from pathlib import Path

import pytest
from connect_journey import (
    TunnelSession,
    attempt,
    direct_page_problems,
    lookup_problems,
    numbered,
    run_check,
    run_far_side,
    settle_back,
    show_machine,
    start_tunnel,
    watching,
)
from macos_install import Bridge, install_bridge
from macos_machine import MacMachine
from macos_report import failure

from dmg_installer.installed_bridge import GROUP, INSTALL_PATHS, describe, group_exists, read_job_loaded

pytestmark = pytest.mark.install_e2e

# `hole bridge status` (docs/reference/cli.md).
NOT_INSTALLED = 2


@pytest.fixture
def bridge(applications_app: Path, shared_folder: Path) -> Iterator[Bridge]:
    with install_bridge(applications_app, shared_folder) as b:
        yield b


@pytest.mark.journey(
    "uninstall-and-load-directly",
    differs="Connects with `hole proxy start`, and runs `hole bridge uninstall` with `sudo`, where Uninstall Helper "
    "runs it through osascript's password prompt; leaves the app itself in Applications (bindreams/hole#1384)",
)
@pytest.mark.parametrize("connected", [False, True], ids=["disconnected", "connected"])
def test_uninstall_helper_leaves_nothing_and_a_page_loads(bridge: Bridge, connected: bool, tmp_path: Path) -> None:
    machine = MacMachine()
    with run_far_side("none", tmp_path, machine) as server:
        before = machine.snapshot()
        show_machine("before the connect", before)
        tunnel = TunnelSession(machine, server, before)
        problems = tunnel.problems
        if connected:
            start_tunnel(bridge.person, None, tunnel, tmp_path)
        with watching(machine, problems) as watch:
            uninstalled = bridge.root.run("bridge", "uninstall")
            if uninstalled.returncode != 0:
                problems.append(f"`hole bridge uninstall` failed: {describe(uninstalled)}")
            as_before = settle_back(watch, machine, before, problems, "the uninstall")
        if (job := read_job_loaded()) is not None:
            problems.append(f"launchd still has the bridge's job after the uninstall:\n{job}")
        if left := [str(path) for path in INSTALL_PATHS if path.exists()]:
            problems.append(f"the uninstall left {left}")
        if attempt(problems, "the reading of the local groups", group_exists):
            problems.append(f"the uninstall left the `{GROUP}` group")
        if attempt(problems, "the reading of the route record", machine.route_record_present):
            problems.append("the uninstall left the tunnel's route record")
        status = bridge.person.run("bridge", "status")
        if status.returncode != NOT_INSTALLED:
            problems.append(f"`hole bridge status` does not say that the bridge is not installed: {describe(status)}")
        if as_before:
            run_check(problems, "the person's lookup after the uninstall", lambda: lookup_problems(machine))
        run_check(
            problems,
            "the page loaded directly after the uninstall",
            lambda: direct_page_problems(machine, server, tmp_path),
        )
    if problems:
        pytest.fail(failure(f"the uninstall is not right:\n{numbered(problems)}"), pytrace=False)
