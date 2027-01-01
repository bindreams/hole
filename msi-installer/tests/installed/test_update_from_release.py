"""The update from Hole 0.7.2, the last release in which each account's app kept the settings, to the MSI under test.

The bridge of 0.7.2 has what the app sent with the last connect, and this Hole's bridge makes the system-wide settings
from that. The theme is the account's own, and its app takes it over.

Each case installs the published 0.7.2 and updates it. The records of an earlier Hole are set aside for its time. The
person is not elevated and is a member of `hole` whose token predates the membership (`member.py`). The cases need the
internet; those that connect need the `ss_plugin_server` example built, that of the theme the repo's `node_modules`.
"""

import json
import subprocess
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from accounts import another_signed_in_account
from app_clients import as_the_person
from connect_journey import SsServer, direct_page_problems, full_tunnel_journey, numbered, run_far_side
from member import UnelevatedMember, assert_only_the_bridges_grant_admits, signed_in_person
from releases import SETTINGS_IN_THE_APP, release_asset_url, released_asset
from service_journeys import (
    assert_kept_from_the_release,
    connect_in_the_release,
    settings_survive_the_update_journey,
)
from support import (
    BIN_DIR,
    BRIDGE_LOG,
    NO_LAUNCH,
    STATE_DIR,
    InstalledCli,
    RestartManager,
    ServiceStart,
    account_folder,
    end_service_process,
    install_msi,
    install_run,
    log_dir,
    run_dashboard,
    running_hole_processes,
    set_aside,
    set_service_start,
    start_service,
    stop_service,
    take_log_baseline,
    wait_until_service_running,
    wait_until_service_stopped,
)
from support import e2e_environment, gsudo_environment, msi_path  # noqa: F401 (fixtures)
from windows_machine import WindowsMachine

pytestmark = pytest.mark.system_wide

RELEASE_SHA256 = "6204aa3c0b3dd273f9d7c61dfe19dc5a9db86228ebcdbe5b00820b87d28f9493"


@pytest.fixture(scope="module")
def release_msi() -> Path:
    return released_asset(release_asset_url(SETTINGS_IN_THE_APP, "windows-amd64.msi"), RELEASE_SHA256)


@pytest.fixture
def update(release_msi: Path, msi_path: Path, request: pytest.FixtureRequest) -> Iterator[Callable[[], None]]:
    """0.7.2, installed and running with no records of its own. The value updates it to the MSI under test, and returns
    when the installer does: the service may still be starting."""
    stem = f"msi-from-release-{request.node.name.removeprefix('test_')}"
    with (
        set_aside(STATE_DIR),
        set_aside(account_folder()),
        install_run(
            request,
            release_msi,
            install_log=log_dir() / f"{stem}-previous-install.log",
            uninstall_log=log_dir() / f"{stem}-uninstall.log",
            restart_manager=RestartManager.ON,
            installed_later=[msi_path],
            install_properties=(NO_LAUNCH,),
        ),
    ):
        yield lambda: install_msi(msi_path, log_dir() / f"{stem}-install.log", properties=(NO_LAUNCH,))


@pytest.fixture
def person(
    update: Callable[[], None], request: pytest.FixtureRequest, gsudo_environment: dict[str, str]
) -> UnelevatedMember:
    """The person who installed 0.7.2."""
    person = signed_in_person(request.node.name, gsudo_environment)
    assert_only_the_bridges_grant_admits(person.recorded("version"))
    return person


@pytest.fixture
def far_side(person: UnelevatedMember) -> Iterator[SsServer]:
    # 0.7.2 adds a route to any server but one on loopback, and Windows refuses it for an address of its own.
    with run_far_side("none", person.scratch, WindowsMachine(person), listen="127.0.0.1") as server:
        yield server


# The settings =========================================================================================================


@pytest.mark.journey(
    "update-from-last-release",
    differs="The update is a quiet `msiexec`, not the app's own update, which takes only a signed file "
    "(bindreams/hole#1403); `hole bridge ipc-send` sends the apps' requests, not their dashboards, and the server has "
    "no plugin (bindreams/hole#1384)",
)
def test_the_settings_are_there_after_the_update(
    person: UnelevatedMember, far_side: SsServer, update: Callable[[], None]
):
    """The person is connected during the update, and then connects with the server they had, importing nothing."""

    def update_and_wait() -> None:
        update()
        wait_until_service_running()
        person.phase = "after the update"

    settings_survive_the_update_journey(as_the_person(person), far_side, WindowsMachine(person), update_and_wait)


# Unlock ===============================================================================================================


@contextmanager
def held_bridge_lock() -> Iterator[None]:
    """Hold the lock a bridge takes before it reads its records: a service started meanwhile stays START_PENDING."""
    import msvcrt  # Windows only

    with (STATE_DIR / "bridge-liveness.lock").open("r+b") as lock:
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        try:
            yield
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


@pytest.mark.journey(
    "lift-lockdown",
    differs="The unlock runs from an elevated Python process, not from the terminal of the page (bindreams/hole#1384)",
)
def test_unlock_before_the_service_has_run_keeps_the_server(
    person: UnelevatedMember, far_side: SsServer, update: Callable[[], None]
):
    """The service of the updated Hole does not get to run, and a Lockdown of 0.7.2 blocks the machine. `hole bridge
    unlock` lifts it and turns Lockdown off. The service, once it runs, has the server and the person's "Always
    connect". It does not connect by itself: the computer was not turned on since the unlock. The person then does."""
    app = as_the_person(person)
    machine = WindowsMachine(person)

    def page_problems() -> list[str]:
        return direct_page_problems(machine, far_side, person.scratch, by_address=True)

    app.do({"SetLockdown": {"enabled": True}})
    server_id = connect_in_the_release(app, far_side, "always_connect")
    stop_service()
    assert page_problems(), "Lockdown of 0.7.2 does not block the machine"

    with held_bridge_lock():
        update()
        set_service_start(ServiceStart.DISABLED)
        end_service_process()
        wait_until_service_stopped()
    records = sorted(path.name for path in STATE_DIR.iterdir())
    assert not {"bridge-layout.json", "bridge-settings.json"} & set(records), f"the new service has run: {records}"
    person.phase = "after the update, with the service stopped"
    assert page_problems(), "no block is in force, so the unlock has nothing to lift"

    unlock = InstalledCli(take_log_baseline(BRIDGE_LOG)).run("bridge", "unlock")
    assert unlock.returncode == 0, person.report("`hole bridge unlock` failed", unlock)
    # Before the service starts: what it does then is not the unlock's.
    lockdown = json.loads((STATE_DIR / "bridge-lockdown.json").read_text(encoding="utf-8"))
    assert lockdown["enabled"] is False, f"the unlock left Lockdown on: {lockdown}"
    problems = page_problems()
    assert not problems, person.report(f"the unlock did not lift the block:\n{numbered(problems)}", unlock)

    def start_and_connect() -> subprocess.CompletedProcess[str]:
        set_service_start(ServiceStart.AUTO)
        start_service()
        person.phase = "after the first start of the new service"
        connection = app.connection_after_the_service_start()
        shown = person.run("bridge", "status")
        assert connection == "stopped", person.report(f"the connection is {connection} after the unlock", shown)
        return app.connect()

    full_tunnel_journey(person, far_side, None, machine, person.scratch, start_and_connect)
    assert_kept_from_the_release(app, server_id, "always_connect")


# The theme ============================================================================================================


def theme_once_the_app_has_run(app: int, folder: Path) -> str:
    """The theme in `folder`, the settings of an account, once its app (process id `app`) has taken them over or has
    ended."""
    # Written last, whatever the app made of the old settings.
    done = folder / "layout.json"
    while not done.exists() and app in [hole.pid for hole in running_hole_processes()]:
        time.sleep(0.2)
    settings = folder / "ui.json"
    assert settings.exists(), f"the app made no {settings}; there is {sorted(folder.iterdir())}"
    return json.loads(settings.read_text(encoding="utf-8"))["theme"]


def test_each_account_keeps_its_theme(update: Callable[[], None], e2e_environment: dict[str, str]):
    """The person chose Light in the dashboard of 0.7.2 and another account System; after the update each has its own.

    The other account's file is written here in the form the person's is checked to have, and its app is started but
    not looked at: WebDriver drives only the person's.
    """
    run_dashboard(e2e_environment, "choosing the light theme in 0.7.2", "choose-light-theme")
    old_settings = json.loads((account_folder() / "config.json").read_text(encoding="utf-8"))
    assert old_settings["theme"] == "light", old_settings
    with another_signed_in_account() as other:
        other_folder = other.app_data / "hole"
        other.write_file(other_folder / "config.json", json.dumps(old_settings | {"theme": "system"}).encode())

        update()
        wait_until_service_running()

        app = other.start(BIN_DIR / "hole.exe")
        assert theme_once_the_app_has_run(app, other_folder) == "system"
        run_dashboard(e2e_environment, "looking at the theme after the update", "light-theme")
