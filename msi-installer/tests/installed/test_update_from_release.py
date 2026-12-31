"""The update from Hole 0.7.2, the last release in which each account's app kept the settings, to the MSI under test.

The bridge of 0.7.2 has what the app sent with the last connect, and this Hole's bridge makes the system-wide settings
from that. The theme is the account's own, and its app takes it over.

Each case installs the published 0.7.2 and updates it. The records of an earlier Hole are set aside for its time. The
person is not elevated and is a member of `hole` whose token predates the membership (`member.py`). The cases need the
internet; those that connect need the `ss_plugin_server` example built, that of the theme the repo's `node_modules`.
"""

import json
import os
import subprocess
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from accounts import another_signed_in_account
from app_requests import AppClient, as_the_person
from connect_journey import (
    ADDRESS_REDIRECT,
    ADDRESS_URL,
    SsServer,
    fetch,
    full_tunnel_journey,
    run_far_side,
    server_entry,
)
from member import UnelevatedMember, assert_only_the_bridges_grant_admits, signed_in_person
from support import (
    BIN_DIR,
    BRIDGE_LOG,
    NO_LAUNCH,
    STATE_DIR,
    InstalledCli,
    RestartManager,
    install_msi,
    install_run,
    kill_installed_hole_processes,
    log_dir,
    released_msi,
    run_dashboard,
    running_hole_processes,
    service_pid,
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

# It stays this release: later ones keep the settings as this one does.
RELEASE = "https://github.com/bindreams/hole/releases/download/releases%2Fhole%2Fv0.7.2/hole-0.7.2-windows-amd64.msi"
RELEASE_SHA256 = "6204aa3c0b3dd273f9d7c61dfe19dc5a9db86228ebcdbe5b00820b87d28f9493"

# The first rule of every list 0.7.2's app sends. This Hole has no such rule: it is what happens when no rule matches.
EVERYTHING_THROUGH_THE_PROXY = {"address": "*", "matching": "wildcard", "action": "proxy"}
# The person's own.
RULE = {"address": "example.org", "matching": "with_subdomains", "action": "block"}
LOCAL_PORT = 4173

ACCOUNT_FOLDER = Path(os.environ.get("APPDATA", "")) / "hole"


@pytest.fixture(scope="module")
def release_msi() -> Path:
    return released_msi(RELEASE, RELEASE_SHA256)


@pytest.fixture
def update(release_msi: Path, msi_path: Path, request: pytest.FixtureRequest) -> Iterator[Callable[[], None]]:
    """0.7.2, installed and running with no records of its own. The value updates it to the MSI under test, and returns
    when the installer does: the service may still be starting."""
    stem = f"msi-from-release-{request.node.name.removeprefix('test_')}"
    with (
        set_aside(STATE_DIR),
        set_aside(ACCOUNT_FOLDER),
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


def assert_kept(app: AppClient, server_id: str, on_startup: str) -> None:
    """The server, the person's own rule, the port and the startup choice of `connect_in_the_release` are there."""
    kept = app.settings()
    assert [server["id"] for server in kept["servers"]] == [server_id], kept
    assert kept["servers"][0]["has_password"], kept
    assert (kept["selected_server"], kept["on_startup"], kept["local_port"]) == (server_id, on_startup, LOCAL_PORT), (
        kept
    )
    assert [stored["rule"] for stored in kept["filters"]] == [RULE], kept


def direct_page_problem(person: UnelevatedMember) -> str | None:
    """What is wrong with a page loaded by address, which needs no name lookup. `None` when it arrives."""
    page = fetch(WindowsMachine(person), ADDRESS_URL, person.scratch, ipv4_only=False)
    return None if page.redirect == ADDRESS_REDIRECT else person.report("the page did not arrive", page.result)


# The settings =========================================================================================================


@pytest.mark.journey(
    "update-from-last-release",
    differs="The update is a quiet `msiexec` (bindreams/hole#1403), `hole bridge ipc-send` sends the apps' requests, "
    "not their dashboards, and the server has no plugin (bindreams/hole#1384)",
)
def test_the_settings_are_there_after_the_update(
    person: UnelevatedMember, far_side: SsServer, update: Callable[[], None]
):
    """The person connects with the server they had, importing nothing."""
    app = as_the_person(person)
    server_id = connect_in_the_release(app, far_side, "do_not_connect")
    app.do("Stop")

    update()
    wait_until_service_running()
    person.phase = "after the update"

    assert app.connection_after_the_service_start() == "stopped", "it connected, against the person's startup choice"
    assert_kept(app, server_id, "do_not_connect")
    full_tunnel_journey(person, far_side, None, WindowsMachine(person), person.scratch, app.connect)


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
    unlock` lifts it; the service, once it runs, has the server and does not connect; the person then does."""
    app = as_the_person(person)
    app.do({"SetLockdown": {"enabled": True}})
    server_id = connect_in_the_release(app, far_side, "restore_last_state")
    stop_service()
    assert direct_page_problem(person) is not None, "Lockdown of 0.7.2 does not block the machine"

    with held_bridge_lock():
        update()
        set_service_start("disabled")
        pid = service_pid()
        assert pid is not None, "the service did not start, so nothing kept it from its records"
        subprocess.run(["taskkill", "/F", "/PID", str(pid)], check=True)
        wait_until_service_stopped()
    records = sorted(path.name for path in STATE_DIR.iterdir())
    assert not {"bridge-layout.json", "bridge-settings.json"} & set(records), f"the new service has run: {records}"
    person.phase = "after the update, with the service stopped"
    assert direct_page_problem(person) is not None, "no block is in force, so the unlock has nothing to lift"

    unlock = InstalledCli(take_log_baseline(BRIDGE_LOG)).run("bridge", "unlock")
    assert unlock.returncode == 0, person.report("`hole bridge unlock` failed", unlock)
    problem = direct_page_problem(person)
    assert problem is None, problem

    set_service_start("auto")
    start_service()
    person.phase = "after the first start of the new service"
    assert app.connection_after_the_service_start() == "stopped", "it connected after an unlock"
    assert_kept(app, server_id, "restore_last_state")
    full_tunnel_journey(person, far_side, None, WindowsMachine(person), person.scratch, app.connect)


# The theme ============================================================================================================


def theme_once_the_app_has_run(app: int, account_folder: Path) -> str:
    """The theme in the account's own file, once `app`, the process id of its app, has made it. Fails when the app ends
    without it."""
    settings = account_folder / "ui.json"
    while not settings.exists():
        assert app in [hole.pid for hole in running_hole_processes()], (
            f"the app ended and left no {settings}; there is {sorted(account_folder.iterdir())}"
        )
        time.sleep(0.2)
    return json.loads(settings.read_text(encoding="utf-8"))["theme"]


def test_each_account_keeps_its_theme(update: Callable[[], None], e2e_environment: dict[str, str]):
    """The person chose Light in the dashboard of 0.7.2 and another account System; after the update each has its own.

    The other account's file is written here in the form the person's is checked to have, and its app is started but
    not looked at: WebDriver drives only the person's.
    """
    run_dashboard(e2e_environment, "choosing the light theme in 0.7.2", "choose-light-theme")
    old_settings = json.loads((ACCOUNT_FOLDER / "config.json").read_text(encoding="utf-8"))
    assert old_settings["theme"] == "light", old_settings
    with another_signed_in_account() as other:
        other_folder = other.app_data / "hole"
        other.write_file(other_folder / "config.json", json.dumps(old_settings | {"theme": "system"}).encode())

        update()
        wait_until_service_running()

        app = other.start(BIN_DIR / "hole.exe")
        try:
            assert theme_once_the_app_has_run(app, other_folder) == "system"
        finally:
            kill_installed_hole_processes()
        run_dashboard(e2e_environment, "looking at the theme after the update", "light-theme")
