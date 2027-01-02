"""What the person's connection does when launchd starts the bridge again: after a restart, after the bridge was killed,
and on the person's next request after it has ended as asked.

The person, not root, adds a server with the app's requests and connects with the one the Connect button sends. A
restart is `launchctl kickstart -k`, the kill a SIGKILL of the bridge's process, after which launchd starts the job
again by itself (`KeepAlive`). A bridge that ends with exit code 0 it leaves alone until something connects. The new bridge goes on as the old one was, whatever "On system startup" says: the computer
was not turned on. The steps are `service_journeys`, shared with the Windows installer suite.
"""

from collections.abc import Iterator

import pytest
from connect_journey import SsServer, run_far_side, tunnel_session
from macos_install import Bridge, User
from macos_install import bridge, person  # noqa: F401 (fixtures)
from macos_machine import MacMachine
from service_journeys import (
    connects_again_journey,
    crash_and_reconnect,
    server_of_the_person,
    starts_beside_stale_route_records_journey,
    stays_disconnected_journey,
)

pytestmark = pytest.mark.install_e2e

CHOICES = pytest.mark.parametrize("on_startup", ["restore_last_state", "do_not_connect"])


@pytest.fixture
def far_side(bridge: Bridge) -> Iterator[SsServer]:
    with run_far_side("none", bridge.folder, MacMachine()) as server:
        yield server


@pytest.fixture
def server_id(bridge: Bridge, person: User, far_side: SsServer) -> Iterator[str]:
    """The far side, added and selected by the person (`server_of_the_person`)."""
    with server_of_the_person(person.app(bridge.folder), far_side) as server_id:
        yield server_id


@pytest.mark.parametrize(
    ("on_startup", "connects_first"),
    [("always_connect", False), ("restore_last_state", True)],
    ids=["always-connect", "restore-last-state"],
)
def test_a_disconnected_person_stays_so_when_launchd_restarts_the_bridge(
    bridge: Bridge, person: User, far_side: SsServer, server_id: str, on_startup: str, connects_first: bool
) -> None:
    """Keep first in this file: in its first case the person has never connected since the install."""
    stays_disconnected_journey(
        person.app(bridge.folder),
        far_side,
        server_id,
        MacMachine(),
        bridge.restart,
        on_startup=on_startup,
        connects_first=connects_first,
    )


@pytest.mark.journey(
    "connect-after-service-restart",
    differs="`hole bridge ipc-send` sends the app's requests, not the dashboard, and the server has no plugin "
    "(bindreams/hole#1384)",
)
@CHOICES
def test_a_connected_person_is_connected_again_when_launchd_restarts_the_bridge(
    bridge: Bridge, person: User, far_side: SsServer, server_id: str, on_startup: str
) -> None:
    connects_again_journey(
        person.app(bridge.folder), far_side, server_id, MacMachine(), bridge.restart, on_startup=on_startup
    )


def test_a_connected_person_is_connected_again_by_their_request_after_the_bridge_ended(
    bridge: Bridge, person: User, far_side: SsServer, server_id: str
) -> None:
    connects_again_journey(
        person.app(bridge.folder),
        far_side,
        server_id,
        MacMachine(),
        bridge.end_and_ask,
        on_startup="restore_last_state",
    )


@pytest.mark.journey(
    "start-beside-stale-route-records",
    differs="The test writes both files, and `hole bridge ipc-send` sends the app's requests, not the dashboard "
    "(bindreams/hole#1384)",
)
def test_the_bridge_starts_beside_stale_route_records(bridge: Bridge, person: User, server_id: str) -> None:
    starts_beside_stale_route_records_journey(person.app(bridge.folder), MacMachine(), bridge.restart)


@CHOICES
def test_a_killed_bridge_comes_back_connected_and_a_stop_leaves_nothing(
    bridge: Bridge, person: User, far_side: SsServer, server_id: str, on_startup: str
) -> None:
    """The stop after the reconnect must leave no route record and the machine as it was before the first start
    (`stop_problems`): a route of the killed bridge's that nobody removed would show."""
    app = person.app(bridge.folder)
    app.change({"set_on_startup": on_startup})
    with tunnel_session(
        person, far_side, None, MacMachine(), bridge.folder, start=app.connect, load_directly=True
    ) as tunnel:
        crash_and_reconnect(tunnel, app, bridge.kill)
