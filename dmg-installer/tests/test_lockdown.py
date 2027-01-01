"""Lockdown on the installed product: its block holds while the person is connected, and Disconnect and Unblock Network
each lift it. The third way out, the troubleshooting page's commands, is `test_lockdown_unlock.py`.

The person, not root, turns Lockdown on with the request the menu item sends and connects without a plugin. What shows
the block is `macos_lockdown`. The page it holds back arrives before the connect and after the lift.

No page is loaded through the tunnel. The far side runs on this machine and its own dials leave through the default
interface, which the block closes: under Lockdown a page through the tunnel cannot arrive on a runner. The runner's own
connection to GitHub goes through the tunnel too, so it is cut for as long as a case holds the block.
"""

import pytest
from connect_journey import TunnelSession, attempt, run_check, run_far_side, show_machine, tunnel_session
from macos_install import Bridge, User
from macos_install import bridge, person  # noqa: F401 (fixtures)
from macos_lockdown import Card, check_block, lockdown_on
from macos_lockdown import card  # noqa: F401 (fixture)

pytestmark = pytest.mark.install_e2e


def lockdown_problems(person: User, bridge: Bridge, *, enabled: bool) -> list[str]:
    found = person.app(bridge.folder).status()["lockdown_enabled"]
    return [] if found == enabled else [f"Lockdown is {'on' if found else 'off'} now"]


def test_the_block_holds_while_connected_and_a_disconnect_lifts_it(bridge: Bridge, person: User, card: Card) -> None:
    """Lockdown stays on for the next connect."""

    def after_the_stop(tunnel: TunnelSession) -> list[str]:
        return [*card.open_problems("after the disconnect"), *lockdown_problems(person, bridge, enabled=True)]

    with (
        run_far_side("none", card.folder, card.machine) as server,
        lockdown_on(person, bridge),
        tunnel_session(
            person, server, None, card.machine, card.folder, load_directly=True, after_stop=after_the_stop
        ) as tunnel,
    ):
        check_block(tunnel, card)


def test_unblock_network_lifts_the_block_and_keeps_the_tunnel(bridge: Bridge, person: User, card: Card) -> None:
    """It also turns Lockdown off. With the block gone the far side's dials leave again, so a page comes through the
    tunnel that stayed up."""
    with (
        run_far_side("none", card.folder, card.machine) as server,
        lockdown_on(person, bridge),
        tunnel_session(person, server, None, card.machine, card.folder, load_directly=True) as tunnel,
    ):
        check_block(tunnel, card)
        person.app(bridge.folder).unblock()
        # The bridge restores pf before it answers, and pf announces nothing: one reading.
        after = attempt(tunnel.problems, "the reading of the machine after Unblock", card.machine.snapshot)
        if after is not None:
            show_machine("after Unblock, still connected", after)
            if after.firewall != tunnel.before.firewall:
                tunnel.problems.append(
                    f"pf after Unblock is not as it was before the start: before {list(tunnel.before.firewall)}, "
                    f"after {list(after.firewall)}"
                )
            tunnel.problems += [
                f"after Unblock, the tunnel is not up as it was: {problem}" for problem in tunnel.problems_of(after)
            ]
        run_check(tunnel.problems, "the page past the tunnel", lambda: card.open_problems("after Unblock"))
        tunnel.load_page_by_address(card.folder, "after Unblock")
        tunnel.problems += lockdown_problems(person, bridge, enabled=False)
