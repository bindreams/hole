"""Lockdown on the installed product: its block holds while the person is connected, and each of the three ways out of
it lifts it: Disconnect, Unblock Network, and the troubleshooting page's commands.

The person, not root, turns Lockdown on with the request the menu item sends and connects without a plugin. The block is
in force when pf is enabled with the rule that carries Lockdown's label, and when a page asked for out of the network
card itself, past the tunnel's routes, does not arrive. The same page arrives before the connect and after the lift.

No page is loaded through the tunnel. The far side runs on this machine and its own dials leave through the default
interface, which the block closes: under Lockdown a page through the tunnel cannot arrive on a runner. The runner's own
connection to GitHub goes through the tunnel too, so it is cut for as long as a case holds the block.
"""

import json
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from connect_journey import (
    Snapshot,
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
    tunnel_session,
    watching,
)
from macos_install import Bridge, User
from macos_install import bridge, person  # noqa: F401 (fixtures)
from macos_machine import MacMachine
from macos_report import failure

from dmg_installer.installed_bridge import LAUNCHD_LABEL, describe, read_job_loaded, sudo

pytestmark = pytest.mark.install_e2e

CARD_PROBE = Path(__file__).with_name("card_probe.py")
# Failure bound on each step of a page asked for out of the network card itself.
CARD_SECONDS = 30

# What launchctl exits with for a stop that launchd is still carrying out (`EINPROGRESS`).
STOP_IN_PROGRESS = 36


@contextmanager
def lockdown_on(person: User, bridge: Bridge) -> Iterator[None]:
    """Lockdown turned on by the person. At the end, whatever the case did, root lifts any block left and turns Lockdown
    off, so that the next case and the runner's connection are not left behind it."""
    person.app(bridge.folder).lockdown_on()
    try:
        yield
    finally:
        if read_job_loaded() is not None:
            lifted = bridge.root.app(bridge.folder).send({"Unblock": {"supersedes": []}}).command
        else:
            lifted = bridge.root.run("bridge", "unlock")
        print(f"=== the block lifted after the case ===\n{describe(lifted)}")


class Card:
    """The network card the machine's default route leaves by, for a page that goes past the tunnel's routes."""

    def __init__(self, machine: MacMachine, folder: Path) -> None:
        self.machine, self.folder = machine, folder
        self.interface = machine.default_interface()

    def _ask(self) -> dict:
        """What the probe says of a page asked for out of the card."""
        probed = self.machine.run_python(CARD_PROBE, self.interface, "1.1.1.1", "80", str(CARD_SECONDS))
        # A probe that did not run raises: it is neither a page nor a block.
        answer = json.loads(probed.stdout) if probed.returncode == 0 else None
        assert answer is not None, f"{CARD_PROBE.name} exited {probed.returncode}: {probed.stderr}"
        return answer

    def open_problems(self, when: str) -> list[str]:
        said = self._ask()
        if (said["answer"] or "").startswith("HTTP/1.1 301"):
            return []
        return [f"a page out of {self.interface} itself does not arrive {when}: {said}"]

    def block_problems(self, snapshot: Snapshot, when: str) -> list[str]:
        """What shows that Lockdown's block is not in force."""
        problems = self.machine.lockdown_block_problems(snapshot)
        said = self._ask()
        if said["connected"]:
            problems.append(f"a connection out of {self.interface} itself, past the tunnel, is made: {said}")
        return [f"{when}, Lockdown's block is not in force: {problem}" for problem in problems]


@pytest.fixture
def card(bridge: Bridge, tmp_path: Path) -> Card:
    card = Card(MacMachine(), tmp_path)
    problems = card.open_problems("before anything is blocked, so its absence would show nothing")
    assert not problems, problems
    return card


def check_block(tunnel: TunnelSession, card: Card) -> None:
    during = tunnel.during
    if during is not None:
        run_check(tunnel.problems, "the check of the block", lambda: card.block_problems(during, "while connected"))


def lockdown_problems(person: User, bridge: Bridge, *, enabled: bool) -> list[str]:
    found = person.app(bridge.folder).status()["lockdown_enabled"]
    return [] if found == enabled else [f"Lockdown is {'on' if found else 'off'} now"]


def test_the_block_holds_while_connected_and_a_disconnect_lifts_it(bridge: Bridge, person: User, card: Card) -> None:
    """Lockdown stays on for the next connect."""

    def after_the_stop(tunnel: TunnelSession) -> list[str]:
        return [*card.open_problems("after the disconnect"), *lockdown_problems(person, bridge, enabled=True)]

    with (
        run_far_side("none", card.folder, card.machine) as server,
        lockdown_on(person, bridge),
        tunnel_session(
            person, server, None, card.machine, card.folder, load_directly=True, after_stop=after_the_stop
        ) as tunnel,
    ):
        check_block(tunnel, card)


def test_unblock_network_lifts_the_block_and_keeps_the_tunnel(bridge: Bridge, person: User, card: Card) -> None:
    """It also turns Lockdown off. With the block gone the far side's dials leave again, so a page comes through the
    tunnel that stayed up."""
    with (
        run_far_side("none", card.folder, card.machine) as server,
        lockdown_on(person, bridge),
        tunnel_session(person, server, None, card.machine, card.folder, load_directly=True) as tunnel,
    ):
        check_block(tunnel, card)
        person.app(bridge.folder).unblock()
        # The bridge restores pf before it answers, and pf announces nothing: one reading.
        after = attempt(tunnel.problems, "the reading of the machine after Unblock", card.machine.snapshot)
        if after is not None:
            show_machine("after Unblock, still connected", after)
            if after.firewall != tunnel.before.firewall:
                tunnel.problems.append(
                    f"pf after Unblock is not as it was before the start: before {list(tunnel.before.firewall)}, "
                    f"after {list(after.firewall)}"
                )
            tunnel.problems += [
                f"after Unblock, the tunnel is not up as it was: {problem}" for problem in tunnel.problems_of(after)
            ]
        run_check(tunnel.problems, "the page past the tunnel", lambda: card.open_problems("after Unblock"))
        tunnel.load_page_by_address(card.folder, "after Unblock")
        tunnel.problems += lockdown_problems(person, bridge, enabled=False)


@pytest.mark.journey(
    "lift-lockdown",
    differs="Turns Lockdown on with `hole bridge ipc-send` and connects with `hole proxy start`; the page's commands run "
    "with `sudo -n` (bindreams/hole#1384)",
)
def test_the_troubleshooting_commands_lift_a_block_the_stopped_bridge_left(
    bridge: Bridge, person: User, card: Card
) -> None:
    """With the person connected, the page's first command stops the bridge, which leaves the block in force, and its
    second lifts it. The last case of this file: the bridge does not start again until the computer does."""
    machine = card.machine
    with run_far_side("none", card.folder, machine) as server, lockdown_on(person, bridge):
        before = machine.snapshot()
        show_machine("before the start", before)
        tunnel = TunnelSession(machine, server, before)
        problems = tunnel.problems
        start_tunnel(person, None, tunnel, card.folder)
        check_block(tunnel, card)
        with watching(machine, problems) as watch:
            stopped = sudo("launchctl", "bootout", f"system/{LAUNCHD_LABEL}")
            if stopped.returncode not in (0, STOP_IN_PROGRESS):
                problems.append(f"`launchctl bootout` failed: {describe(stopped)}")
            else:
                # The page: "If the unlock line answers that a bridge is running, wait a moment and run it again."
                # launchd announces no unload; the CI step timeout bounds a job that never goes.
                while read_job_loaded() is not None:
                    time.sleep(0.5)
            stranded = attempt(problems, "the reading of the machine after the bridge stopped", machine.snapshot)
            if stranded is not None:
                show_machine("after the bridge stopped", stranded)
                run_check(
                    problems,
                    "the check of the block after the bridge stopped",
                    lambda: card.block_problems(
                        stranded, "after the bridge stopped, so the unlock has nothing to lift"
                    ),
                )
            unlocked = bridge.root.run("bridge", "unlock")
            if unlocked.returncode != 0:
                problems.append(f"`hole bridge unlock` failed: {describe(unlocked)}")
            if settle_back(watch, machine, before, problems, "the unlock"):
                run_check(problems, "the person's lookup after the unlock", lambda: lookup_problems(machine))
        run_check(problems, "the page past the tunnel", lambda: card.open_problems("after the unlock"))
        run_check(
            problems,
            "the page loaded directly after the unlock",
            lambda: direct_page_problems(machine, server, card.folder),
        )
        if problems:
            pytest.fail(
                failure(f"the block is not lifted as the troubleshooting page says:\n{numbered(problems)}"),
                pytrace=False,
            )
