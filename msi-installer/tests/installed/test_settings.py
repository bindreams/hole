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
    connects_again_journey,
    elevated_helper_journey,
    server_of_the_person,
    starts_beside_stale_route_records_journey,
    stays_disconnected_journey,
)
from support import (
    BRIDGE_LOG,
    SERVICE,
    STATE_DIR,
    LogBaseline,
    log_gained,
    restart_service,
    run_bounded,
    set_aside,
    take_log_baseline,
)
from support import gsudo_environment, installed_hole, msi_path  # noqa: F401 (fixtures)
from windows_machine import WindowsMachine

pytestmark = pytest.mark.system_wide

# This module's install and uninstall logs (`installed_hole`).
MSIEXEC_LOG_STEM = "msi-settings"


@pytest.fixture(scope="module", autouse=True)
def log_before_the_install() -> Iterator[LogBaseline]:
    """The bridge's log as the module's install found it. That install starts with no settings: an uninstall keeps them.
    `autouse` puts this before the install."""
    with set_aside(STATE_DIR):
        yield take_log_baseline(BRIDGE_LOG)


def handled_power_on() -> str:
    """The start of the computer for which the service handled the startup choice last, as it records it."""
    import winreg  # Windows only

    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\{SERVICE}\Boot") as key:
        return winreg.QueryValueEx(key, "HandledPowerOn")[0]


def newest_power_on() -> str:
    """The newest start of the computer in the System log, in the form of `handled_power_on`. A resume from hibernation
    (boot type 2) is none."""
    script = (
        "$boot = Get-WinEvent -FilterHashtable "
        "@{LogName='System'; ProviderName='Microsoft-Windows-Kernel-Boot'; Id=27} -ErrorAction Stop "
        "| Where-Object { $_.Properties[0].Value -in 0, 1 } | Select-Object -First 1; "
        '"$($boot.RecordId)@$($boot.TimeCreated.ToFileTimeUtc())"'
    )
    read = run_bounded(["pwsh", "-NoProfile", "-Command", script], "the read of the System log")
    assert read.returncode == 0, read.stderr
    return read.stdout.strip()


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


def test_the_service_records_for_which_start_of_the_computer_it_decided(
    member: UnelevatedMember, log_before_the_install: LogBaseline
):
    """The service can read and watch the Event Log as the account it runs as, after the install and after a restart."""
    app = as_the_person(member)

    def assert_recorded(since: LogBaseline, when: str) -> None:
        app.connection_after_the_service_start()
        assert handled_power_on() == newest_power_on(), f"after {when}"
        logged = log_gained(since)
        assert "cannot watch the Windows Event Log" not in logged, f"after {when}:\n{logged}"

    assert_recorded(log_before_the_install, "the install")
    before_the_restart = take_log_baseline(BRIDGE_LOG)
    restart_for(member)
    assert_recorded(before_the_restart, "the restart")


def test_always_connect_connects_nobody_when_the_service_restarts(
    member: UnelevatedMember, far_side: SsServer, server_id: str
):
    """Keep before every test that connects: the person never has since the install."""
    stays_disconnected_journey(
        as_the_person(member),
        far_side,
        server_id,
        WindowsMachine(member),
        lambda: restart_for(member),
        on_startup="always_connect",
        connects_first=False,
    )


@pytest.mark.journey(
    "connect-after-service-restart",
    differs="`hole bridge ipc-send` sends the app's requests, not the dashboard, and the server has no plugin "
    "(bindreams/hole#1384)",
)
@pytest.mark.parametrize("on_startup", ["restore_last_state", "do_not_connect"])
def test_a_connected_person_is_connected_again_when_the_service_restarts(
    member: UnelevatedMember, far_side: SsServer, server_id: str, on_startup: str
):
    connects_again_journey(
        as_the_person(member),
        far_side,
        server_id,
        WindowsMachine(member),
        lambda: restart_for(member),
        on_startup=on_startup,
    )


@pytest.mark.journey(
    "start-beside-stale-route-records",
    differs="The test writes both files, and `hole bridge ipc-send` sends the app's requests, not the dashboard "
    "(bindreams/hole#1384)",
)
def test_the_service_starts_beside_stale_route_records(member: UnelevatedMember, server_id: str):
    starts_beside_stale_route_records_journey(
        as_the_person(member), WindowsMachine(member), lambda: restart_for(member)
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
