"""Uninstall Helper, chosen while the person is connected, leaves nothing of the bridge, and the person's next page loads
directly.

The app's Uninstall Helper runs `hole bridge uninstall` as root through osascript's password prompt; here it runs under
`sudo`. Afterwards launchd has no bridge job, the helper, its plist, its socket, its plugin folders and the `hole` group
are gone, the machine's routes, DNS and pf are as they were before the connect, and the person's lookups and a page
loaded directly work.
"""

import difflib
from pathlib import Path

import pytest
from connect_journey import (
    attempt,
    direct_page_problems,
    lookup_problems,
    run_check,
    run_far_side,
    show_machine,
    start_tunnel,
    watching,
)
from macos_install import Bridge, Person
from macos_install import bridge, person  # noqa: F401 (fixtures)
from macos_machine import MacMachine

from dmg_installer.installed_bridge import INSTALL_PATHS, bridge_log, describe, group_exists, read_job_loaded

pytestmark = pytest.mark.install_e2e


@pytest.mark.journey(
    "uninstall-and-load-directly",
    differs="Connects with `hole proxy start`, and runs `hole bridge uninstall` with `sudo`, where Uninstall Helper "
    "runs it through osascript's password prompt (bindreams/hole#1384)",
)
def test_uninstall_helper_leaves_nothing_and_a_page_loads(bridge: Bridge, person: Person, tmp_path: Path) -> None:
    machine = MacMachine()
    problems: list[str] = []
    with run_far_side("none", tmp_path, machine) as server:
        before = machine.snapshot()
        show_machine("before the connect", before)
        start_tunnel(person, server, None, machine, tmp_path, before, problems)
        with watching(machine, problems) as watch:
            uninstalled = bridge.run("bridge", "uninstall")
            if uninstalled.returncode != 0:
                problems.append(f"`hole bridge uninstall` failed: {describe(uninstalled)}")
            settled = attempt(
                problems,
                "the reading of the machine after the uninstall",
                lambda: watch.settle(machine.snapshot, lambda snapshot: snapshot == before),
            )
        if (job := read_job_loaded()) is not None:
            problems.append(f"launchd still has the bridge's job after the uninstall:\n{job}")
        if left := [p for p in INSTALL_PATHS if p.exists()]:
            problems.append(f"the uninstall left {left}")
        if group_exists():
            problems.append("the uninstall left the `hole` group")
        if settled is not None:
            show_machine("after the uninstall", settled.reading)
            if settled.unsettled:
                changes = difflib.unified_diff(
                    before.lines(), settled.reading.lines(), "before the connect", "after the uninstall", lineterm=""
                )
                problems.append(
                    f"{settled.unsettled}; the machine after the uninstall is not as it was before the connect:\n"
                    + "\n".join(changes)
                )
            else:
                run_check(problems, "the person's lookup after the uninstall", lambda: lookup_problems(machine))
        run_check(
            problems,
            "the page loaded directly after the uninstall",
            lambda: direct_page_problems(machine, server, tmp_path),
        )
    if problems:
        numbered = "\n".join(f"{n}. {problem}" for n, problem in enumerate(problems, 1))
        pytest.fail(f"the uninstall is not right:\n{numbered}\n=== bridge log ===\n{bridge_log()}", pytrace=False)
