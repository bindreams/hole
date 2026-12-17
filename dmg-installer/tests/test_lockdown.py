"""The kill switch (Lockdown) on the installed product: its block holds while the person is connected, and each of the
three ways out of it lifts it: Disconnect, Unblock Network, and the troubleshooting page's commands.

The person, not root, turns Lockdown on with the request the menu item sends (`SetLockdown`, over the bridge's socket
with `hole bridge ipc-send`) and connects without a plugin. The block is pf enabled with the ruleset that carries
Lockdown's label. Once lifted, the machine's routes, DNS and pf must be as they were before the start, and the person's
lookups and a page loaded directly must work.

No page is loaded while the block holds. The far side runs on this machine and its own dials leave through the default
interface, which the block closes: under Lockdown a page through the tunnel cannot arrive on a runner. The runner's own
connection to GitHub goes through the tunnel too, so it is cut for as long as a case holds the block.
"""

import difflib
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from connect_journey import (
    Snapshot,
    attempt,
    direct_page_problems,
    lookup_problems,
    run_check,
    run_far_side,
    show_machine,
    start_tunnel,
    tunnel_problems,
    tunnel_session,
    watching,
)
from macos_install import UNBLOCK_REQUEST, Bridge, Person, lockdown_request, record, send
from macos_install import bridge, person  # noqa: F401 (fixtures)
from macos_machine import MacMachine

from dmg_installer.installed_bridge import LAUNCHD_LABEL, bridge_log, describe, read_job_loaded, sudo

pytestmark = pytest.mark.install_e2e


@contextmanager
def lockdown_on(person: Person, bridge: Bridge, folder: Path) -> Iterator[None]:
    """Lockdown turned on by the person; at the end, whatever the block did, root lifts any block left and turns
    Lockdown off through the product (Unblock Network while the bridge runs, `hole bridge unlock` when it does not), so
    the next case and the runner's connection are not left behind it."""
    on = send(person, lockdown_request(True), folder)
    if on.returncode != 0:
        pytest.fail(person.report("the person could not turn Lockdown on", on), pytrace=False)
    try:
        yield
    finally:
        lifted = (
            send(bridge, UNBLOCK_REQUEST, folder) if read_job_loaded() is not None else bridge.run("bridge", "unlock")
        )
        print(f"=== the block lifted after the case ===\n{describe(lifted)}")


def block_problems(machine: MacMachine, snapshot: Snapshot, when: str) -> list[str]:
    return [f"{when}, Lockdown's block is not in force: {p}" for p in machine.lockdown_block_problems(snapshot)]


@pytest.mark.journey(
    "connect-with-lockdown",
    differs="Turns Lockdown on with `hole bridge ipc-send`, connects and disconnects with `hole proxy start` and `hole "
    "proxy stop`, and loads no page while connected (bindreams/hole#1384)",
)
def test_the_block_holds_while_connected_and_lifts_on_disconnect(
    bridge: Bridge, person: Person, shared_folder: Path, tmp_path: Path
) -> None:
    machine = MacMachine()
    with run_far_side("none", tmp_path, machine) as server, lockdown_on(person, bridge, shared_folder):
        with tunnel_session(person, server, None, machine, tmp_path, load_directly=True) as tunnel:
            if tunnel.during is not None:
                tunnel.problems += block_problems(machine, tunnel.during, "while connected")


@pytest.mark.journey(
    "unblock-network",
    differs="Turns Lockdown on and sends Unblock with `hole bridge ipc-send`, the requests the menu items send; "
    "connects and disconnects with `hole proxy start` and `hole proxy stop` (bindreams/hole#1384)",
)
def test_unblock_network_lifts_the_block_and_keeps_the_tunnel(
    bridge: Bridge, person: Person, shared_folder: Path, tmp_path: Path
) -> None:
    machine = MacMachine()
    with run_far_side("none", tmp_path, machine) as server, lockdown_on(person, bridge, shared_folder):
        with tunnel_session(person, server, None, machine, tmp_path, load_directly=True) as tunnel:
            if tunnel.during is not None:
                tunnel.problems += block_problems(machine, tunnel.during, "while connected, before Unblock")
            unblocked = send(person, UNBLOCK_REQUEST, shared_folder)
            if unblocked.returncode != 0:
                tunnel.problems.append(f"the person's Unblock failed: {describe(unblocked)}")
            # The bridge restores pf before it answers, and pf announces nothing: one reading.
            after = attempt(tunnel.problems, "the reading of the machine after Unblock", machine.snapshot)
            if after is not None:
                show_machine("after Unblock, still connected", after)
                if after.firewall != tunnel.before.firewall:
                    tunnel.problems.append(
                        f"pf after Unblock is not as it was before the start: before {list(tunnel.before.firewall)}, "
                        f"after {list(after.firewall)}"
                    )
                tunnel.problems += [
                    f"after Unblock, the tunnel is not up as it was: {p}"
                    for p in tunnel_problems(machine, tunnel.before, after, tunnel.address)
                ]


@pytest.mark.journey(
    "lift-lockdown",
    differs="Turns Lockdown on with `hole bridge ipc-send` and connects with `hole proxy start`; the troubleshooting "
    "commands run with `sudo -n`, as the page gives them (bindreams/hole#1384)",
)
def test_the_troubleshooting_commands_lift_a_block_the_stopped_bridge_left(
    bridge: Bridge, person: Person, shared_folder: Path, tmp_path: Path
) -> None:
    """With the person connected under Lockdown, the bridge service is stopped, which leaves the block in force; the
    commands of the troubleshooting page (`launchctl bootout`, then `hole bridge unlock`) lift it."""
    machine = MacMachine()
    problems: list[str] = []
    with run_far_side("none", tmp_path, machine) as server, lockdown_on(person, bridge, shared_folder):
        before = machine.snapshot()
        show_machine("before the start", before)
        _, during = start_tunnel(person, server, None, machine, tmp_path, before, problems)
        if during is not None:
            problems += block_problems(machine, during, "while connected")
        with watching(machine, problems) as watch:
            stopped = sudo("launchctl", "bootout", f"system/{LAUNCHD_LABEL}")
            if stopped.returncode != 0:
                problems.append(
                    f"`launchctl bootout` failed: {describe(stopped)}\n"
                    f"{record('sudo', '-n', 'launchctl', 'print', f'system/{LAUNCHD_LABEL}')}"
                )
            # The bridge stops its tunnel before it exits and pf announces nothing: one reading.
            stranded = attempt(problems, "the reading of the machine after the bridge stopped", machine.snapshot)
            if stranded is not None:
                show_machine("after the bridge stopped", stranded)
                problems += [
                    f"{p}, so the unlock cannot be seen to lift it"
                    for p in block_problems(machine, stranded, "after the bridge stopped")
                ]
            unlocked = bridge.run("bridge", "unlock")
            if unlocked.returncode != 0:
                problems.append(f"`hole bridge unlock` failed: {describe(unlocked)}")
            settled = attempt(
                problems,
                "the reading of the machine after the unlock",
                lambda: watch.settle(machine.snapshot, lambda snapshot: snapshot == before),
            )
        if settled is not None:
            show_machine("after the unlock", settled.reading)
            if settled.unsettled:
                changes = difflib.unified_diff(
                    before.lines(), settled.reading.lines(), "before the start", "after the unlock", lineterm=""
                )
                problems.append(
                    f"{settled.unsettled}; the machine after the unlock is not as it was before the start:\n"
                    + "\n".join(changes)
                )
            else:
                run_check(problems, "the person's lookup after the unlock", lambda: lookup_problems(machine))
        run_check(
            problems,
            "the page loaded directly after the unlock",
            lambda: direct_page_problems(machine, server, tmp_path),
        )
    if problems:
        numbered = "\n".join(f"{n}. {problem}" for n, problem in enumerate(problems, 1))
        pytest.fail(
            f"the block is not lifted as the troubleshooting page says:\n{numbered}\n=== bridge log ===\n{bridge_log()}",
            pytrace=False,
        )
