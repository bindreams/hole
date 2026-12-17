"""The person's tunnel comes back when launchd restarts the bridge, and the person connects again afterwards.

The person, not root, starts a full tunnel without a plugin. launchd then stops the bridge and starts it
(`launchctl kickstart -k`), which is what an update and a crash restart do too. The new bridge reads the target the
person's Connect left and starts the tunnel again before it answers anyone (`boot::recover_then_reconcile`), so once it
answers, the machine must show the tunnel and a page must come through the far side. Then the person disconnects, and
connects again from scratch.
"""

from pathlib import Path

import pytest
from connect_journey import (
    ADDRESS_REDIRECT,
    ADDRESS_TARGETS,
    ADDRESS_URL,
    full_tunnel_journey,
    page_problems,
    run_check,
    run_far_side,
    settle_tunnel,
    tunnel_problems,
    tunnel_session,
    watching,
)
from macos_install import Bridge, Person, restart_bridge
from macos_install import bridge, person  # noqa: F401 (fixtures)
from macos_machine import MacMachine

pytestmark = pytest.mark.install_e2e


@pytest.mark.journey(
    "connect-after-service-restart",
    differs="launchd restarts the bridge on `launchctl kickstart -k`; the person connects and disconnects with "
    "`hole proxy start` and `hole proxy stop`, not with the buttons (bindreams/hole#1384)",
)
def test_the_tunnel_comes_back_when_launchd_restarts_the_bridge(
    request: pytest.FixtureRequest, bridge: Bridge, person: Person, shared_folder: Path, tmp_path: Path
) -> None:
    machine = MacMachine()
    with run_far_side("none", tmp_path, machine) as server:
        with tunnel_session(person, server, None, machine, tmp_path, load_directly=True) as tunnel:
            with watching(machine, tunnel.problems) as watch:
                restart_bridge(request, bridge, shared_folder)
                during = settle_tunnel(watch, machine, tunnel.before, tunnel.address, tunnel.problems, "the restart")
            run_check(
                tunnel.problems,
                "the page by address after the restart",
                lambda: page_problems(
                    machine,
                    server,
                    "by address after the restart",
                    ADDRESS_URL,
                    ADDRESS_REDIRECT,
                    ADDRESS_TARGETS,
                    tmp_path,
                    ipv4_only=False,
                ),
            )
            if during is not None:
                tunnel.problems += tunnel_problems(machine, tunnel.before, during, tunnel.address)
        full_tunnel_journey(person, server, None, machine, tmp_path, load_directly=True)
