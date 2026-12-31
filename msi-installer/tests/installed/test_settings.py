"""The system-wide settings, which the bridge keeps, on the installed product: a person's app adds a server and connects
with it, the service restarts, and an account outside the `hole` group changes them through the elevated helper.

The person is not elevated and is a member of `hole` whose token predates the membership (`member.py`). A connect from
the settings is always a full tunnel, so the far side is that of `test_full_tunnel.py`, with no plugin: it needs the
`ss_plugin_server` example built and the internet.
"""

import subprocess
import uuid
from collections.abc import Iterator

import pytest
from app_requests import SUCCESS, AppClient, as_an_administrator, as_the_person
from connect_journey import (
    ADDRESS_REDIRECT,
    ADDRESS_URL,
    SsServer,
    fetch,
    full_tunnel_journey,
    run_far_side,
    server_entry,
)
from member import UnelevatedMember, assert_only_the_bridges_grant_admits, remove_from_hole_group
from member import member  # noqa: F401 (fixture)
from support import SERVICE, STATE_DIR, restart_service, set_aside
from support import gsudo_environment, installed_hole, msi_path  # noqa: F401 (fixtures)
from windows_machine import WindowsMachine

pytestmark = pytest.mark.system_wide

# This module's install and uninstall logs (`installed_hole`).
MSIEXEC_LOG_STEM = "msi-settings"


@pytest.fixture(scope="module", autouse=True)
def no_earlier_settings() -> Iterator[None]:
    """The module's install starts with no settings: an uninstall keeps them. `autouse` puts this before the install."""
    with set_aside(STATE_DIR):
        yield


@pytest.fixture
def far_side(member: UnelevatedMember) -> Iterator[SsServer]:
    with run_far_side("none", member.scratch, WindowsMachine(member)) as server:
        yield server


@pytest.fixture
def server_id(member: UnelevatedMember, far_side: SsServer) -> Iterator[str]:
    """The person adds the far side to the servers and selects it. Afterwards the bridge is disconnected, and the server
    and the startup choice are as they were."""
    assert_only_the_bridges_grant_admits(member.recorded("version"))
    app = as_the_person(member)
    entry = server_entry(far_side.description, None) | {"id": str(uuid.uuid4())}
    app.change({"add_servers": [entry]}, {"select_server": {"id": entry["id"]}})
    yield entry["id"]
    app.do("Stop")
    app.change({"set_on_startup": "restore_last_state"}, {"delete_server": {"id": entry["id"]}})


def assert_kept(app: AppClient, server_id: str, on_startup: str) -> None:
    kept = app.settings()
    assert [server["id"] for server in kept["servers"]] == [server_id], kept
    assert (kept["selected_server"], kept["on_startup"]) == (server_id, on_startup), kept


@pytest.mark.journey(
    "connect-after-service-restart",
    differs="`hole bridge ipc-send` sends the app's requests, not the dashboard, and the server has no plugin "
    "(bindreams/hole#1384)",
)
@pytest.mark.parametrize(
    ("on_startup", "connects_first"),
    [("restore_last_state", True), ("always_connect", False)],
    ids=["restore-last-state", "always-connect"],
)
def test_the_service_connects_by_itself_when_it_starts(
    member: UnelevatedMember, far_side: SsServer, server_id: str, on_startup: str, connects_first: bool
):
    """The server a person added carries their traffic after a restart of the service, with nobody asking for it."""
    app = as_the_person(member)
    app.change({"set_on_startup": on_startup})

    def restart_and_be_connected() -> subprocess.CompletedProcess[str]:
        if connects_first:
            app.connect()
        restart_service()
        member.phase = f"after a restart of the {SERVICE} service"
        connection = app.connection_after_the_service_start()
        shown = member.run("bridge", "status")
        assert connection == "connected", member.report(f"the service did not connect: {connection}", shown)
        return shown

    full_tunnel_journey(member, far_side, None, WindowsMachine(member), member.scratch, restart_and_be_connected)
    assert_kept(app, server_id, on_startup)


def test_do_not_connect_holds_when_the_service_starts(member: UnelevatedMember, far_side: SsServer, server_id: str):
    """With "Do not connect", a restart of the service ends the connection, and the server is still there."""
    app = as_the_person(member)
    app.change({"set_on_startup": "do_not_connect"})
    app.connect()
    restart_service()
    member.phase = f"after a restart of the {SERVICE} service"

    assert app.connection_after_the_service_start() == "stopped"
    relayed = far_side.relayed()
    page = fetch(WindowsMachine(member), ADDRESS_URL, member.scratch, ipv4_only=False)
    assert page.redirect == ADDRESS_REDIRECT, member.report("a page does not load without the tunnel", page.result)
    assert far_side.relayed() == relayed, "the page went through the tunnel"
    assert_kept(app, server_id, "do_not_connect")


def test_an_account_outside_the_group_changes_the_settings_through_the_elevated_helper(member: UnelevatedMember):
    """The last case of this file: it takes the person out of `hole`, and lets them in again at its end."""
    before = member.recorded("version")
    assert_only_the_bridges_grant_admits(before)
    remove_from_hole_group(before["user_sid"])
    restart_service()
    person, helper = as_the_person(member), as_an_administrator(member.scratch)
    was = helper.settings()
    port = {"ChangeSettings": {"set_local_port": was["local_port"] + 100}}

    # The app's own request. One who then says no to the administrator prompt is left with this.
    refused = person.send(port)
    assert member.socket_refusal is not None, "the bridge still admits the person, so nothing here needs the helper"
    assert refused.command.returncode != 0 and refused.outcome != SUCCESS, refused
    assert helper.settings() == was

    # They say yes, and the bridge takes the change.
    assert helper.send(port).outcome == SUCCESS
    changed = was | {"local_port": was["local_port"] + 100}
    assert helper.settings() == changed

    # They say yes, and the bridge refuses the change.
    entry = {"id": "x", "name": "x", "server": "192.0.2.1", "server_port": 1, "method": "aes-256-gcm", "password": "x"}
    rejected = helper.send({"ChangeSettings": {"add_servers": [entry | {"plugin": "not-bundled"}]}})
    assert rejected.outcome is not None and rejected.outcome["kind"] == "change_rejected", rejected
    assert "not bundled" in rejected.outcome["message"], rejected
    assert helper.settings() == changed

    # They grant themselves permanent access along with a change, and need no helper for the next one.
    put_back = {"ChangeSettings": {"set_local_port": was["local_port"]}}
    assert helper.send(put_back, helper=("grant-access", "--then-send-file")).outcome == SUCCESS
    member.phase = "after the change that granted access"
    assert person.settings() == was
    person.change({"set_proxy_http": not was["proxy_http"]})
    assert person.settings() == was | {"proxy_http": not was["proxy_http"]}
    person.change({"set_proxy_http": was["proxy_http"]})
