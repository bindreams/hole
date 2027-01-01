"""The person's settings and connection when the service starts again, when it crashes, and after an update: the part
that does not depend on the platform.

The platform's lane hands each journey the person's `AppClient` and how its service manager restarts or kills the
service. A connect from the settings is always a full tunnel, so the far side is a `run_far_side` with no plugin.
"""

import subprocess
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager

from app_requests import REFUSED_SERVER, AppClient, Helper, TempFiles
from connect_journey import (
    Ending,
    MachineView,
    SsServer,
    TunnelSession,
    direct_page_problems,
    full_tunnel_journey,
    numbered,
    remains_problems,
    run_check,
    server_entry,
    stop_problems,
    watching,
)

# The first rule of every list 0.7.2's app sends. This Hole has no such rule: it is what happens when no rule matches.
EVERYTHING_THROUGH_THE_PROXY = {"address": "*", "matching": "wildcard", "action": "proxy"}
# The person's own.
RULE = {"address": "example.org", "matching": "with_subdomains", "action": "block"}
LOCAL_PORT = 4173

# The settings and a restart ===========================================================================================


@contextmanager
def server_of_the_person(app: AppClient, server: SsServer) -> Iterator[str]:
    """The person adds `server` to the servers and selects it. Afterwards the bridge is disconnected, and the server
    and the startup choice are as they were. The value is the server's id."""
    entry = server_entry(server.description, None) | {"id": str(uuid.uuid4())}
    app.change({"add_servers": [entry]}, {"select_server": {"id": entry["id"]}})
    yield entry["id"]
    app.disconnect()
    app.change({"set_on_startup": "restore_last_state"}, {"delete_server": {"id": entry["id"]}})


def assert_kept(app: AppClient, server_id: str, on_startup: str) -> None:
    kept = app.settings()
    assert [server["id"] for server in kept["servers"]] == [server_id], kept
    assert (kept["selected_server"], kept["on_startup"]) == (server_id, on_startup), kept


def connects_by_itself_journey(
    app: AppClient,
    server: SsServer,
    server_id: str,
    machine: MachineView,
    restart: Callable[[], None],
    *,
    on_startup: str,
    connects_first: bool,
) -> None:
    """The server a person added carries their traffic after a restart of the service, with nobody asking for it."""
    app.change({"set_on_startup": on_startup})

    def restart_and_be_connected() -> subprocess.CompletedProcess[str]:
        if connects_first:
            app.connect()
        restart()
        connection = app.connection_after_the_service_start()
        shown = app.hole.run("bridge", "status")
        assert connection == "connected", app.hole.report(f"the service did not connect: {connection}", shown)
        return shown

    full_tunnel_journey(app.hole, server, None, machine, app.scratch, restart_and_be_connected)
    assert_kept(app, server_id, on_startup)


def stays_disconnected_journey(
    app: AppClient,
    server: SsServer,
    server_id: str,
    machine: MachineView,
    restart: Callable[[], None],
    *,
    on_startup: str,
    connected: bool,
) -> None:
    """After a restart of the service the person is not connected, the machine is as it was before they connected, a
    page loads directly, and the server is still there.

    With `connected` they are connected when the service restarts; without, they have disconnected.
    """
    app.change({"set_on_startup": on_startup})
    before = machine.snapshot()
    last = app.connect()
    if not connected:
        last = app.disconnect()

    def restart_and_stay_so(problems: list[str]) -> None:
        restart()
        if (connection := app.connection_after_the_service_start()) != "stopped":
            problems.append(f"the connection is {connection} after the restart, not stopped")

    check = stop_problems if connected else remains_problems
    problems = check(machine, before, Ending("the restart", restart_and_stay_so))
    run_check(problems, "the page after the restart", lambda: direct_page_problems(machine, server, app.scratch))
    assert not problems, app.hole.report(f"the restart is not right:\n{numbered(problems)}", last)
    assert_kept(app, server_id, on_startup)


# A crash ==============================================================================================================


def crash_and_reconnect(tunnel: TunnelSession, app: AppClient, crash: Callable[[], None]) -> None:
    """`crash` the service under `tunnel`, and wait until the one the service manager starts has the tunnel up again:
    until then the route record is the crashed run's, or absent. What is wrong is added to the tunnel's problems.

    The bridge is asked first: a reconnect's last step, the DNS servers, comes with no notice on Windows.
    """
    with watching(tunnel.machine, tunnel.problems) as watch:
        crash()
        if (connection := app.connection_after_the_service_start()) != "connected":
            tunnel.problems.append(f"the restarted bridge is {connection}, not connected")
        tunnel.settle(watch, "the crash")
    tunnel.load_page_by_address(app.scratch, "after the crash")


# An account the bridge refuses ========================================================================================


# The helper's report of a change that the bridge stored.
KEPT = {"answered": "kept"}


def elevated_helper_journey(app: AppClient, files: TempFiles, helper: AppClient) -> None:
    """An account outside the `hole` group changes the settings through the elevated helper, and then lets itself in.

    `app` and `files` are the account's own, and `helper` what the app runs elevated for it.
    """
    was = helper.settings()
    port = {"ChangeSettings": {"set_local_port": was["local_port"] + 100}}

    # The app's own request. One who then says no to the administrator prompt is left with this.
    refused = app.hand_over(port, files)
    failure = (refused.report or {}).get("failed", {})
    assert failure.get("kind") == "not_reached" and failure["detail"].startswith("permission denied"), refused
    assert helper.settings() == was

    # They say yes, and the bridge takes the change.
    stored = helper.hand_over(port, files)
    assert stored.report == KEPT, helper.hole.report(f"the change was not stored: {stored.report}", stored.command)
    changed = was | {"local_port": was["local_port"] + 100}
    assert helper.settings() == changed

    # They say yes, and the bridge refuses the change.
    rejected = helper.hand_over({"ChangeSettings": {"add_servers": [REFUSED_SERVER]}}, files)
    answer = (rejected.report or {}).get("answered")
    assert isinstance(answer, dict) and "is not bundled with Hole" in answer.get("rejected", ""), rejected
    assert helper.settings() == changed

    # They grant themselves permanent access along with a change, and need no helper for the next one.
    put_back = {"ChangeSettings": {"set_local_port": was["local_port"]}}
    granted = helper.hand_over(put_back, files, Helper.GRANT_AND_SEND)
    assert granted.command.returncode == 0 and granted.report == KEPT, helper.hole.report(
        f"the change that grants access failed: {granted.report}", granted.command
    )
    assert app.settings() == was
    app.change({"set_proxy_http": not was["proxy_http"]})
    assert app.settings() == was | {"proxy_http": not was["proxy_http"]}
    app.change({"set_proxy_http": was["proxy_http"]})


# An update from 0.7.2 =================================================================================================


def connect_in_the_release(app: AppClient, server: SsServer, on_startup: str) -> str:
    """Press Connect in 0.7.2's app, with `server`, the person's rule and `on_startup` set there. Return the server's
    id."""
    entry = server_entry(server.description, None) | {"id": str(uuid.uuid4())}
    config = {
        "server": entry,
        "local_port": LOCAL_PORT,
        "filters": [EVERYTHING_THROUGH_THE_PROXY, RULE],
    }
    app.do({"Start": {"config": config, "attempt_id": str(uuid.uuid4()), "on_startup": on_startup}})
    return entry["id"]


def assert_kept_from_the_release(app: AppClient, server_id: str, on_startup: str) -> None:
    """The server, the person's own rule, the port and the startup choice of `connect_in_the_release` are there."""
    assert_kept(app, server_id, on_startup)
    kept = app.settings()
    assert kept["servers"][0]["has_password"], kept
    assert kept["local_port"] == LOCAL_PORT, kept
    assert [stored["rule"] for stored in kept["filters"]] == [RULE], kept


def settings_survive_the_update_journey(
    app: AppClient, server: SsServer, machine: MachineView, update: Callable[[], None]
) -> None:
    """The person is connected in 0.7.2, with "Do not connect" on system startup. After `update`, which returns once the
    new service runs, they are not, and the machine is as it was before they connected. They then connect with the server
    they had, importing nothing."""
    before = machine.snapshot()
    server_id = connect_in_the_release(app, server, "do_not_connect")

    def update_and_stay_disconnected(problems: list[str]) -> None:
        update()
        if (connection := app.connection_after_the_service_start()) != "stopped":
            problems.append(f"the connection is {connection} after the update, against the person's startup choice")

    problems = stop_problems(machine, before, Ending("the update", update_and_stay_disconnected))
    shown = app.hole.run("bridge", "status")
    assert not problems, app.hole.report(f"the update is not right:\n{numbered(problems)}", shown)
    assert_kept_from_the_release(app, server_id, "do_not_connect")
    full_tunnel_journey(app.hole, server, None, machine, app.scratch, app.connect)
