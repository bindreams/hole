"""The troubleshooting page's commands lift a Lockdown block that the stopped bridge left.

The commands stop the bridge, which does not start again until the computer does: the case has an install of its own.
"""

import time

import pytest
from connect_journey import Ending, TunnelSession, attempt, run_check, run_far_side, show_machine, tunnel_session
from macos_install import Bridge, User
from macos_install import bridge, person  # noqa: F401 (fixtures)
from macos_lockdown import Card, check_block, lockdown_on
from macos_lockdown import card  # noqa: F401 (fixture)

from dmg_installer.installed_bridge import LAUNCHD_LABEL, LAUNCHD_STOP_IN_PROGRESS, describe, read_job_loaded, sudo

pytestmark = pytest.mark.install_e2e


@pytest.mark.journey(
    "lift-lockdown",
    differs="Turns Lockdown on with `hole bridge ipc-send` and connects with `hole proxy start`; the page's commands run "
    "with `sudo -n` (bindreams/hole#1384)",
)
def test_the_troubleshooting_commands_lift_a_block_the_stopped_bridge_left(
    bridge: Bridge, person: User, card: Card
) -> None:
    """With the person connected, the page's first command stops the bridge, which leaves the block in force, and its
    second lifts it."""

    def follow_the_page(problems: list[str]) -> None:
        stopped = sudo("launchctl", "bootout", f"system/{LAUNCHD_LABEL}")
        if stopped.returncode not in (0, LAUNCHD_STOP_IN_PROGRESS):
            problems.append(f"`launchctl bootout` failed: {describe(stopped)}")
        else:
            # The page: "If the unlock line answers that a bridge is running, wait a moment and run it again."
            # launchd announces no unload; the CI step timeout bounds a job that never goes.
            while attempt(problems, "the reading of the bridge's job", read_job_loaded) is not None:
                time.sleep(0.5)
        stranded = attempt(problems, "the reading of the machine after the bridge stopped", card.machine.snapshot)
        if stranded is not None:
            show_machine("after the bridge stopped", stranded)
            run_check(
                problems,
                "the check of the block after the bridge stopped",
                lambda: card.block_problems(stranded, "after the bridge stopped, so the unlock has nothing to lift"),
            )
        unlocked = bridge.root.run("bridge", "unlock")
        if unlocked.returncode != 0:
            problems.append(f"`hole bridge unlock` failed: {describe(unlocked)}")

    def after_the_unlock(_: TunnelSession) -> list[str]:
        return card.open_problems("after the unlock")

    with (
        run_far_side("none", card.folder, card.machine) as server,
        lockdown_on(person, bridge),
        tunnel_session(
            person,
            server,
            None,
            card.machine,
            card.folder,
            ending=Ending("the unlock", follow_the_page),
            load_directly=True,
            after_stop=after_the_unlock,
        ) as tunnel,
    ):
        check_block(tunnel, card)
