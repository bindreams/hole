"""What the person's connection does when launchd starts the bridge again: after a restart, and after the bridge was
killed.

The person, not root, adds a server with the app's requests and connects with the one the Connect button sends. A
restart is `launchctl kickstart -k`, the kill a SIGKILL of the bridge's process, after which launchd starts the job
again by itself (`KeepAlive`). "On system startup" decides what the new bridge does; the steps are `service_journeys`,
shared with the Windows installer suite. The bridge killed under a full tunnel leaves its route record and its routes:
the next one clears them, whether or not it then connects.
"""

from collections.abc import Callable, Iterator

import pytest
from connect_journey import SsServer, run_far_side, tunnel_session
from macos_install import Bridge, User
from macos_install import bridge, person  # noqa: F401 (fixtures)
from macos_machine import MacMachine
from macos_report import failure
from service_journeys import (
    connects_by_itself_journey,
    crash_and_reconnect,
    server_of_the_person,
    stays_disconnected_journey,
)

pytestmark = pytest.mark.install_e2e

RESTARTS = pytest.mark.parametrize("start_again", [Bridge.restart, Bridge.kill], ids=["restarted", "killed"])


@pytest.fixture
def far_side(bridge: Bridge) -> Iterator[SsServer]:
    with run_far_side("none", bridge.folder, MacMachine()) as server:
        yield server


@pytest.fixture
def server_id(bridge: Bridge, person: User, far_side: SsServer) -> Iterator[str]:
    """The far side, added and selected by the person (`server_of_the_person`)."""
    with server_of_the_person(person.app(bridge.folder), far_side) as server_id:
        yield server_id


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
def test_the_bridge_connects_by_itself_when_launchd_restarts_it(
    bridge: Bridge, person: User, far_side: SsServer, server_id: str, on_startup: str, connects_first: bool
) -> None:
    connects_by_itself_journey(
        person.app(bridge.folder),
        far_side,
        server_id,
        MacMachine(),
        bridge.restart,
        on_startup=on_startup,
        connects_first=connects_first,
    )


@RESTARTS
def test_do_not_connect_holds_when_the_bridge_starts_again(
    bridge: Bridge, person: User, far_side: SsServer, server_id: str, start_again: Callable[[Bridge], None]
) -> None:
    """With "Do not connect" the connection ends with the bridge that had it. A killed one cleaned up nothing, so what
    is left of its tunnel is the next one's to clear."""
    machine = MacMachine()
    stays_disconnected_journey(
        person.app(bridge.folder),
        far_side,
        server_id,
        machine,
        lambda: start_again(bridge),
        on_startup="do_not_connect",
        connected=True,
    )
    if machine.route_record_present():
        pytest.fail(failure("the ended connection's route record is still there"), pytrace=False)


def test_a_disconnected_person_stays_so_when_launchd_restarts_the_bridge(
    bridge: Bridge, person: User, far_side: SsServer, server_id: str
) -> None:
    stays_disconnected_journey(
        person.app(bridge.folder),
        far_side,
        server_id,
        MacMachine(),
        bridge.restart,
        on_startup="restore_last_state",
        connected=False,
    )


def test_a_killed_bridge_comes_back_connected_and_a_stop_leaves_nothing(
    bridge: Bridge, person: User, far_side: SsServer, server_id: str
) -> None:
    """The stop after the reconnect must leave no route record and the machine as it was before the first start
    (`stop_problems`): a route of the killed bridge's that nobody removed would show."""
    app = person.app(bridge.folder)
    with tunnel_session(
        person, far_side, None, MacMachine(), bridge.folder, start=app.connect, load_directly=True
    ) as tunnel:
        crash_and_reconnect(tunnel, app, bridge.kill)
