"""The installed product leaves no route record and no route of its own after the tunnel's adapter dies under it
(bindreams/hole#1416).

Two ways the adapter goes while a full tunnel is up, each followed by the person's stop:

- Windows restarts the adapter (`pnputil /restart-device`, as another tool or the system does). The device becomes a
  phantom with no IP interface, its routes gone with it; the bridge's engine, reading an error from it, then closes
  it and the adapter is deleted. The stop's deletes then name an interface that no longer exists.
- The bridge crashes (`taskkill /F` of the service's process). The adapter is left as a phantom whose name still
  resolves; the service manager restarts the bridge, which recovers the crashed run's routes and reconnects before it
  serves a request (`hole_bridge::boot`).

After the stop the bridge's route record must be gone, the machine as it was before the start (`stop_problems`), and
the persistent route store must hold none of the tunnel's routes: Windows adds those back to the next adapter of the
same name. While the tunnel is up it must hold none either.

The far side is the `ss_plugin_server` example with no plugin, on loopback, as in `test_full_tunnel.py`: the cases are
about the routes, which every plugin installs alike. A separate file with its own install and `msiexec` logs: a case
that leaves the machine changed cannot change what `test_full_tunnel.py` meets.
"""

import json
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from connect_journey import (
    SPLIT_ROUTES,
    MachineReadError,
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
from support import service_process, wait_until_service_restarted
from support import gsudo_environment, installed_hole, msi_path  # noqa: F401 (fixtures)
from windows_machine import WindowsMachine

pytestmark = pytest.mark.system_wide

# This module's install and uninstall logs (`installed_hole`).
MSIEXEC_LOG_STEM = "msi-route-record"

# The device instance of every adapter Hole mints: wintun's software device under `HOLE_ADAPTER_GUID`
# (`tun_engine::device::identity`).
ADAPTER_INSTANCE = r"SWD\Wintun\{8A3D1E6C-2F47-4B9A-9C1D-5E7F2A3B4C5D}"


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
        settled = watch.settle(
            machine.snapshot, lambda snapshot: not tunnel_problems(before, snapshot, server.description["server"])
        )
    show_machine("while the tunnel is up", settled.reading)
    assert not problems and not settled.unsettled, member.report(
        f"the tunnel did not come up: {[*problems, settled.unsettled]}", started
    )
    return interfaces_gained(before, settled.reading)[0], started


def persistent_problems(machine: WindowsMachine, tunnel: str, when: str) -> list[str]:
    """The tunnel's routes in the persistent store: a split route, or any route on the tunnel's interface."""
    try:
        held = machine.persistent_routes()
    except MachineReadError as e:
        return [f"the persistent route store could not be read {when}: {e}"]
    ours = [route for route in held if route.destination in SPLIT_ROUTES or route.interface == tunnel]
    return [f"the persistent route store holds the tunnel's routes {when}: {ours}"] if ours else []


def run_case(member: UnelevatedMember, scratch: Path, kill_the_adapter: Callable[[WindowsMachine, str], None]) -> None:
    """Start a full tunnel, check the persistent store, `kill_the_adapter(machine, tunnel)`, stop, and check what
    remains."""
    machine = WindowsMachine(member)
    with run_far_side("none", scratch, machine) as server:
        before = machine.snapshot()
        show_machine("before the start", before)
        # The stop runs whatever the start did, so no case leaves a tunnel up for the next one to find.
        try:
            tunnel, started = start_tunnel(member, machine, server, before)
            problems = persistent_problems(machine, tunnel, "while the tunnel is up")
            kill_the_adapter(machine, tunnel)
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

    Measured on Windows 11 (#1416), four runs: the restart leaves the device a phantom (`CM_PROB_PHANTOM`) with no IP
    interface, so it is already gone from a snapshot, while its alias, LUID and index still resolve. Within a second
    the bridge's engine, reading an error from the device, closes it, the adapter is deleted and the alias stops
    resolving. Nothing creates it again. IP Helper's notices come with the phantom, none with the deletion, so the wait
    reads the alias again with no cap, as `wait_until_service_restarted` does: an adapter that is never deleted is the
    CI step's bound to end.
    """
    restarted = subprocess.run(
        ["pnputil", "/restart-device", ADAPTER_INSTANCE], capture_output=True, text=True, errors="replace"
    )
    assert restarted.returncode == 0, f"pnputil /restart-device exited {restarted.returncode}: {restarted.stdout}"
    while machine.interface_named(tunnel):
        # Paced re-check (testing.md class 3): no notice marks the deletion, and the alias is re-read with no cap.
        time.sleep(_ALIAS_REREAD_SECONDS)


def crash_the_bridge(machine: WindowsMachine, tunnel: str) -> None:
    """Kill the service's process, and return once the service manager has it running again."""
    _, pid = service_process()
    assert pid != 0, "the HoleBridge service has no process while the tunnel is up"
    killed = subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True, text=True, errors="replace")
    assert killed.returncode == 0, f"taskkill of the bridge (pid {pid}) exited {killed.returncode}: {killed.stdout}"
    wait_until_service_restarted(pid)


def test_a_stop_after_the_adapter_restarted_leaves_no_route_record(member: UnelevatedMember):
    member.phase = "a stop after the tunnel's adapter restarted"
    run_case(member, member.scratch, restart_the_adapter)


def test_a_stop_after_the_bridge_crashed_leaves_no_route_record(member: UnelevatedMember):
    member.phase = "a stop after the bridge crashed under a tunnel and was restarted"
    run_case(member, member.scratch, crash_the_bridge)
