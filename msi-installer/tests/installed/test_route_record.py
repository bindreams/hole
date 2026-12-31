"""The installed product leaves no route record and no route of its own after the tunnel's adapter dies under it.

Two ways the adapter goes while a full tunnel is up, each followed by the person's stop:

- Windows restarts the adapter (`pnputil /restart-device`). Its routes go, the bridge's packet loop reads an error from
  the device and closes it, and the adapter is deleted. The stop's deletes then name an interface that is gone.
- The bridge crashes (`taskkill /F` of the service's process). The service manager restarts it, and it recovers the
  crashed run's routes and reconnects before it serves a request (`hole_bridge::boot`).

After the stop the bridge's route record must be gone and the machine as it was before the start (`stop_problems`).
Neither then nor while the tunnel is up may the persistent route store hold a route of the tunnel: Windows adds those
back to the next adapter of the same name.

The far side is the `ss_plugin_server` example with no plugin, as in `test_full_tunnel.py`. A separate file with its own
install and `msiexec` logs: a case that leaves the machine changed cannot change what `test_full_tunnel.py` meets.
"""

import json
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from connect_journey import (
    ChangeWatch,
    MachineReadError,
    Settled,
    Snapshot,
    SsServer,
    fail_unless_started,
    interfaces_gained,
    report_teardown_failure,
    run_far_side,
    server_entry,
    show_machine,
    stop_problems,
    tunnel_problems,
    watching,
)
from member import UnelevatedMember
from member import member  # noqa: F401 (fixture)
from support import BRIDGE_SOCKET, service_pid, wait_until_service_restarted
from support import gsudo_environment, installed_hole, msi_path  # noqa: F401 (fixtures)
from windows_machine import WindowsMachine

pytestmark = pytest.mark.system_wide

# This module's install and uninstall logs (`installed_hole`).
MSIEXEC_LOG_STEM = "msi-route-record"

# Every split route the bridge adds on Windows (`tun_engine::routing::split`).
SPLIT_ROUTES = ("0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1")

# The device instance of every adapter Hole mints: wintun's software device under `HOLE_ADAPTER_GUID`
# (`tun_engine::device::identity`).
ADAPTER_INSTANCE = r"SWD\Wintun\{8A3D1E6C-2F47-4B9A-9C1D-5E7F2A3B4C5D}"


def settle_up(watch: ChangeWatch, machine: WindowsMachine, server: SsServer, before: Snapshot) -> Settled[Snapshot]:
    return watch.settle(
        machine.snapshot,
        lambda snapshot: not tunnel_problems(machine, before, snapshot, server.description["server"]),
    )


def fail_unless_up(
    member: UnelevatedMember,
    problems: list[str],
    settled: Settled[Snapshot],
    started: subprocess.CompletedProcess[str],
) -> None:
    show_machine("while the tunnel is up", settled.reading)
    assert not problems and not settled.unsettled, member.report(
        f"the tunnel did not come up: {[*problems, settled.unsettled]}", started
    )


def start_tunnel(
    member: UnelevatedMember, machine: WindowsMachine, server: SsServer, before: Snapshot
) -> tuple[str, subprocess.CompletedProcess[str]]:
    """Start a full tunnel to `server`; once the machine shows it up, return the name of the interface it added and how
    the start ended."""
    config = member.scratch / "server.json"
    config.write_text(json.dumps(server_entry(server.description, None)), encoding="utf-8")
    problems: list[str] = []
    with watching(machine, problems) as watch:
        started = member.run("proxy", "start", "--config-file", str(config))
        fail_unless_started(member, started, "a full tunnel through a server with no plugin")
        settled = settle_up(watch, machine, server, before)
    fail_unless_up(member, problems, settled, started)
    return interfaces_gained(before, settled.reading)[0], started


def fail_unless_reconnected(member: UnelevatedMember, machine: WindowsMachine) -> None:
    """Ask the restarted bridge for its status, which must say that it is connected.

    The bridge serves no request before its reconnect has ended, so the answer comes after the start's last step, the
    DNS servers. Windows gives no notice of those, so a wait on notices alone can miss them.
    """
    status = machine.run_curl(
        "--silent", "--show-error", "--unix-socket", str(BRIDGE_SOCKET), "http://localhost/v1/status"
    )
    assert status.returncode == 0 and json.loads(status.stdout)["running"], member.report(
        "the restarted bridge is not connected", status
    )


def persistent_problems(machine: WindowsMachine, tunnel: str, when: str) -> list[str]:
    """The tunnel's routes in the persistent store: a split route, or any route on the tunnel's interface."""
    try:
        held = machine.persistent_routes()
    except MachineReadError as e:
        return [f"the persistent route store could not be read {when}: {e}"]
    ours = [route for route in held if route.destination in SPLIT_ROUTES or route.interface == tunnel]
    return [f"the persistent route store holds the tunnel's routes {when}: {ours}"] if ours else []


def run_case(
    member: UnelevatedMember,
    scratch: Path,
    kill_the_adapter: Callable[[WindowsMachine, str], None],
    *,
    reconnects: bool,
) -> None:
    """Start a full tunnel, check the persistent store, `kill_the_adapter(machine, tunnel)`, stop, and check what
    remains. With `reconnects`, the stop waits until the bridge has the tunnel up again: until then the route record is
    the crashed run's, or absent."""
    machine = WindowsMachine(member)
    with run_far_side("none", scratch, machine) as server:
        before = machine.snapshot()
        show_machine("before the start", before)
        # The stop runs whatever the start did, so no case leaves a tunnel up for the next one to find.
        try:
            tunnel, started = start_tunnel(member, machine, server, before)
            problems = persistent_problems(machine, tunnel, "while the tunnel is up")
            kill_the_adapter(machine, tunnel)
            if reconnects:
                fail_unless_reconnected(member, machine)
                unwatched: list[str] = []
                with watching(machine, unwatched) as watch:
                    settled = settle_up(watch, machine, server, before)
                fail_unless_up(member, unwatched, settled, started)
        except BaseException:
            for problem in stop_problems(member, machine, before):
                report_teardown_failure(problem, primary_ok=False)
            raise
        problems += stop_problems(member, machine, before)
        problems += persistent_problems(machine, tunnel, "after the stop")
    if problems:
        numbered = "\n".join(f"{n}. {problem}" for n, problem in enumerate(problems, 1))
        pytest.fail(member.report(f"{member.phase}:\n{numbered}", started), pytrace=False)


# How often the wait for the adapter's deletion reads the alias again.
_ALIAS_REREAD_SECONDS = 0.1


def restart_the_adapter(machine: WindowsMachine, tunnel: str) -> None:
    """Restart the tunnel's adapter as Windows does, and return once the adapter is deleted.

    The restart leaves a device with no IP interface, whose alias still resolves until the bridge closes it. IP Helper
    gives no notice of the deletion, so the alias is read again with no cap: an adapter that is never deleted is the CI
    step's bound to end.
    """
    restarted = subprocess.run(
        ["pnputil", "/restart-device", ADAPTER_INSTANCE], capture_output=True, text=True, errors="replace"
    )
    assert restarted.returncode == 0, f"pnputil /restart-device exited {restarted.returncode}: {restarted.stdout}"
    while machine.interface_named(tunnel):
        time.sleep(_ALIAS_REREAD_SECONDS)


def crash_the_bridge(machine: WindowsMachine, tunnel: str) -> None:
    """Kill the service's process, and return once the service manager has it running again."""
    pid = service_pid()
    assert pid is not None, "the HoleBridge service has no process while the tunnel is up"
    killed = subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True, text=True, errors="replace")
    assert killed.returncode == 0, f"taskkill of the bridge (pid {pid}) exited {killed.returncode}: {killed.stdout}"
    wait_until_service_restarted(pid)


def test_a_stop_after_the_adapter_restarted_leaves_no_route_record(member: UnelevatedMember):
    member.phase = "a stop after the tunnel's adapter restarted"
    run_case(member, member.scratch, restart_the_adapter, reconnects=False)


def test_a_stop_after_the_bridge_crashed_leaves_no_route_record(member: UnelevatedMember):
    member.phase = "a stop after the bridge crashed under a tunnel and was restarted"
    run_case(member, member.scratch, crash_the_bridge, reconnects=True)
