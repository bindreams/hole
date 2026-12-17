"""Install the built Hole.app's bridge as root and connect through each bundled plugin and without one.

Every other test that starts a plugin runs the bridge from the build's staging directory, where the plugins sit beside
`hole`. This one runs the bridge the way a user's machine does: `hole bridge install` copies the `hole` binary to
/Library/PrivilegedHelperTools and launchd runs that copy as root. A start that names a bundled plugin must still find
it.

The connection itself is `connect_journey`, shared with the Windows installer suite: a SOCKS-only start as root that
fetches a local page, and a full tunnel, started by the person who installed the product, not root, that fetches pages
from outside the machine and, for a plugin that carries UDP, sends a QUIC Version Negotiation probe through it. After
the stop the person loads a page directly, and the machine's routes, DNS and pf are as they were before the start.
"""

from pathlib import Path

import pytest
from connect_journey import SERVER_IDS, SERVERS, connect_and_fetch, full_tunnel_journey, run_far_side
from connect_journey import ss_server, target  # noqa: F401 (fixtures)
from macos_install import Bridge, Person
from macos_install import bridge, person  # noqa: F401 (fixtures)
from macos_machine import MacMachine

pytestmark = pytest.mark.install_e2e


@pytest.mark.parametrize(("plugin", "ss_server"), SERVERS, indirect=["ss_server"], ids=SERVER_IDS)
def test_installed_bridge_connects(
    bridge: Bridge, ss_server: dict, target: tuple[int, str], plugin: str | None, tmp_path: Path
) -> None:
    connect_and_fetch(bridge, ss_server, plugin, target, tmp_path)


@pytest.mark.journey(
    "connect-full-tunnel",
    differs="Starts the tunnel with `hole proxy start`, not with the Connect button (bindreams/hole#1384)",
)
@pytest.mark.journey(
    "disconnect-and-load-directly",
    differs="Stops the tunnel with `hole proxy stop`, not with the Disconnect button (bindreams/hole#1384)",
)
@pytest.mark.parametrize(("plugin", "kind"), SERVERS, ids=SERVER_IDS)
def test_installed_bridge_carries_a_full_tunnel(person: Person, plugin: str | None, kind: str, tmp_path: Path) -> None:
    """The default of `hole proxy start`, as the person: every route in the tunnel, DNS pointed at Hole, pages from
    outside the machine; after the stop, the machine as it was and a page loaded directly.

    The far side runs on this machine, so its own dials leave through the default interface, not the routing table the
    tunnel now owns. It is reached at the interface's own address, so the product installs the host route that keeps its
    connection to the server out of the tunnel, and the case checks that it is installed and removed. The system
    delivers to an address of its own locally, so nothing crosses that route.

    It needs the internet.
    """
    machine = MacMachine()
    with run_far_side(kind, tmp_path, machine) as server:
        full_tunnel_journey(person, server, plugin, machine, tmp_path, load_directly=True)
