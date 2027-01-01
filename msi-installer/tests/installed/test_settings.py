"""The system-wide settings, which the bridge keeps, on the installed product: a person's app adds a server and connects
with it, the service restarts, and an account outside the `hole` group changes them through the elevated helper.

The person is not elevated and is a member of `hole` whose token predates the membership (`member.py`). A connect from
the settings is always a full tunnel, so the far side is that of `test_full_tunnel.py`, with no plugin: it needs the
`ss_plugin_server` example built and the internet.
"""

from collections.abc import Iterator

import pytest
from app_clients import PersonTempFiles, as_an_administrator, as_the_person
from connect_journey import SsServer, run_far_side
from member import UnelevatedMember, assert_only_the_bridges_grant_admits, remove_from_hole_group
from member import member  # noqa: F401 (fixture)
from service_journeys import (
    connects_by_itself_journey,
    elevated_helper_journey,
    server_of_the_person,
    stays_disconnected_journey,
)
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
    """The far side, added and selected by the person (`server_of_the_person`)."""
    assert_only_the_bridges_grant_admits(member.recorded("version"))
    with server_of_the_person(as_the_person(member), far_side) as server_id:
        yield server_id


def restart_for(member: UnelevatedMember) -> None:
    restart_service()
    member.phase = f"after a restart of the {SERVICE} service"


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
    connects_by_itself_journey(
        as_the_person(member),
        far_side,
        server_id,
        WindowsMachine(member),
        lambda: restart_for(member),
        on_startup=on_startup,
        connects_first=connects_first,
    )


def test_do_not_connect_holds_when_the_service_starts(member: UnelevatedMember, far_side: SsServer, server_id: str):
    """With "Do not connect", a restart of the service ends the connection, and the server is still there."""
    stays_disconnected_journey(
        as_the_person(member),
        far_side,
        server_id,
        WindowsMachine(member),
        lambda: restart_for(member),
        on_startup="do_not_connect",
        connected=True,
    )


def test_an_account_outside_the_group_changes_the_settings_through_the_elevated_helper(member: UnelevatedMember):
    """Keep last in this file: it takes the person out of `hole`, and they are admitted again only by the grant at its
    end."""
    before = member.recorded("version")
    assert_only_the_bridges_grant_admits(before)
    remove_from_hole_group(before["user_sid"])
    restart_service()
    outside = member.recorded("version")
    assert outside["socket_refusal"] is not None, "the bridge still admits the person, so nothing here needs the helper"
    elevated_helper_journey(as_the_person(member), PersonTempFiles(member), as_an_administrator(member.scratch))
