"""Lockdown on the installed product, for the cases that end its block: the person turns it on, and the network card says
whether it holds.

The block is in force when pf is enabled with the rule that carries Lockdown's label, and when a page asked for out of
the network card itself, past the tunnel's routes, does not arrive.
"""

import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from app_requests import SUCCESS
from connect_journey import Snapshot, TunnelSession, numbered, report_teardown_failure, run_check
from macos_install import Bridge, User
from macos_machine import MacMachine
from macos_report import failure

from dmg_installer.installed_bridge import JobReadError, describe, read_job_loaded

CARD_PROBE = Path(__file__).with_name("card_probe.py")
# Failure bound on each step of a page asked for out of the network card itself.
CARD_SECONDS = 30


def _unblock(bridge: Bridge) -> tuple[bool, str]:
    sent = bridge.root.app(bridge.folder).send({"Unblock": {"supersedes": []}})
    return sent.command.returncode == 0 and sent.outcome == SUCCESS, f"{sent.outcome}, {describe(sent.command)}"


def _unlock(bridge: Bridge) -> tuple[bool, str]:
    lifted = bridge.root.run("bridge", "unlock")
    return lifted.returncode == 0, describe(lifted)


def _lift_problems(bridge: Bridge) -> list[str]:
    """Have root lift any block and turn Lockdown off, which both commands do when there is nothing to lift too: the
    request where a bridge runs, the command where none does."""
    problems: list[str] = []
    try:
        ways = [_unlock if read_job_loaded() is None else _unblock]
    except JobReadError as e:
        problems.append(f"launchd did not say whether the bridge is loaded: {e}")
        ways = [_unlock, _unblock]
    said = []
    for way in ways:
        done, ended = way(bridge)
        said.append(ended)
        if done:
            break
    else:
        problems.append(f"Lockdown's block was not lifted after the case: {said}")
    print(f"=== the lift of the block after the case ===\n{said}")
    return problems


@contextmanager
def lockdown_on(person: User, bridge: Bridge) -> Iterator[None]:
    """Lockdown turned on by the person. At the end, whatever the case did, root lifts any block left and turns Lockdown
    off, so that the next case and the runner's connection are not left behind it. A lift that fails fails the case."""
    ok = False
    try:
        person.app(bridge.folder).lockdown_on()
        yield
        ok = True
    finally:
        problems: list[str] = []
        run_check(problems, "the lift of the block after the case", lambda: _lift_problems(bridge))
        if problems:
            report_teardown_failure(failure(numbered(problems)), primary_ok=ok)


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
