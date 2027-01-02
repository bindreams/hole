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
    ROUTE_RECORD_OF_NO_START,
    Ending,
    MachineView,
    SsServer,
    TunnelSession,
    direct_page_problems,
    full_tunnel_journey,
    is_one_of_a_start,
    numbered,
    remains_problems,
    route_records,
    run_check,
    server_entry,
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


def connects_again_journey(
    app: AppClient,
    server: SsServer,
    server_id: str,
    machine: MachineView,
    restart: Callable[[], None],
    *,
    on_startup: str,
) -> None:
    """A person who is connected when the service restarts is connected again, with nobody asking for it, whatever they
    chose for the system startup: the computer was not turned on. The route record keeps its name, which is that of the
    start of the computer."""
    app.change({"set_on_startup": on_startup})

    def connect_and_restart() -> subprocess.CompletedProcess[str]:
        app.connect()
        recorded = route_records(machine)
        restart()
        connection = app.connection_after_the_service_start()
        shown = app.hole.run("bridge", "status")
        assert connection == "connected", app.hole.report(f"the service did not connect: {connection}", shown)
        assert route_records(machine) == recorded, app.hole.report(f"the route record was {recorded}", shown)
        return shown

    full_tunnel_journey(app.hole, server, None, machine, app.scratch, connect_and_restart)
    assert_kept(app, server_id, on_startup)


def stays_disconnected_journey(
    app: AppClient,
    server: SsServer,
    server_id: str,
    machine: MachineView,
    restart: Callable[[], None],
    *,
    on_startup: str,
    connects_first: bool,
) -> None:
    """A person who is not connected when the service restarts stays so, whatever they chose for the system startup: the
    computer was not turned on. The machine is as it was before, a page loads directly, and the server is still there.

    With `connects_first` they have connected and disconnected; without, they never connected with this server.
    """
    app.change({"set_on_startup": on_startup})
    before = machine.snapshot()
    last = app.hole.run("bridge", "status")
    if connects_first:
        app.connect()
        last = app.disconnect()

    def restart_and_stay_so(problems: list[str]) -> None:
        restart()
        if (connection := app.connection_after_the_service_start()) != "stopped":
            problems.append(f"the connection is {connection} after the restart, not stopped")

    problems = remains_problems(machine, before, Ending("the restart", restart_and_stay_so))
    run_check(problems, "the page after the restart", lambda: direct_page_problems(machine, server, app.scratch))
    assert not problems, app.hole.report(f"the restart is not right:\n{numbered(problems)}", last)
    assert_kept(app, server_id, on_startup)


# Any start but this one: no system makes such a name.
ROUTE_RECORD_OF_ANOTHER_START = "bridge-routes.1-another.json"


def starts_beside_stale_route_records_journey(
    app: AppClient, machine: MachineView, restart: Callable[[], None]
) -> None:
    """The service starts beside a route record from before a restart of the computer and a damaged one of an older Hole.
    The first is gone. The second has the name of this start of the computer, so that the next one removes it, and a
    connect is refused until then. Needs a selected server."""
    assert route_records(machine) == [], "the journey deletes every route record at its end"
    try:
        machine.write_state_file(ROUTE_RECORD_OF_ANOTHER_START, "{}")
        machine.write_state_file(ROUTE_RECORD_OF_NO_START, "{")
        restart()
        connection = app.connection_after_the_service_start()
        left = route_records(machine)
        shown = app.hole.run("bridge", "status")
        assert connection == "stopped", app.hole.report(f"the connection is {connection}", shown)
        assert is_one_of_a_start(left) and left != [ROUTE_RECORD_OF_ANOTHER_START], app.hole.report(
            f"the route records are {left}", shown
        )
        refused = app.send({"Start": {"source": "settings", "attempt_id": str(uuid.uuid4())}})
        assert refused.returncode != 0, app.hole.report("the connect was not refused", refused)
        assert route_records(machine) == left, app.hole.report(f"the route record was {left}", refused)
    finally:
        for name in route_records(machine):
            machine.delete_state_file(name)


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


def answered(reply: str | dict) -> dict:
    """The helper's report of the bridge's `reply` to a change of the settings. That changes nothing of the public status,
    so the answer supersedes no line of it."""
    return {"answered": {"reply": reply, "superseded": []}}


# The report of a change that the bridge stored.
KEPT = answered("kept")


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
    reply = (rejected.report or {}).get("answered", {}).get("reply")
    assert isinstance(reply, dict) and "is not bundled with Hole" in reply.get("rejected", ""), rejected
    assert rejected.report == answered({"rejected": reply["rejected"]}), rejected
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
    """The person is connected in 0.7.2, with "Do not connect" on system startup. After `update`, which installs this
    Hole and returns once its service runs, they are connected again: an install is no startup of the computer. They
    disconnect, and connect with the server they had, importing nothing."""
    server_ids: list[str] = []

    def connect_and_update() -> subprocess.CompletedProcess[str]:
        server_ids.append(connect_in_the_release(app, server, "do_not_connect"))
        update()
        connection = app.connection_after_the_service_start()
        shown = app.hole.run("bridge", "status")
        assert connection == "connected", app.hole.report(f"the update ended the connection: {connection}", shown)
        return shown

    full_tunnel_journey(app.hole, server, None, machine, app.scratch, connect_and_update)
    assert_kept_from_the_release(app, server_ids[0], "do_not_connect")
    full_tunnel_journey(app.hole, server, None, machine, app.scratch, app.connect)
