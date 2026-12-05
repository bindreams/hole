"""An uninstall leaves no Hole process running, no file an update left, and no account's start-on-login entry.

The process cases install for themselves, leave the dashboard running, uninstall, and read the process list. The
dashboard is the one the installer's `LaunchApp` opened (elevated here: the runner's shell is), or one a person opened by
hand, not elevated. The uninstall is `/quiet` with Restart Manager off, as the other modules' teardowns run it, or on,
the shipped default.

The update-leftover cases install, add the files in-place updates leave beside the installed ones, uninstall, and
read what is left of the install folder.

The start-on-login case turns the setting on from the dashboard, as a person does, writes the entries of the accounts
it cannot drive, uninstalls, and reads every root.
"""

import json
import re
import secrets
import shutil
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

import pytest
from member import ADMINISTRATORS_SID
from support import (
    AUTOSTART_NAME,
    AUTOSTART_RUN_VALUE,
    BIN_DIR,
    CLI_LOG,
    DASHBOARD_E2E_TIMEOUT_SECONDS,
    E2E_MEDIUM,
    HOLE_CLI_TIMEOUT_SECONDS,
    INSTALL_DIR,
    RUN_AT_MEDIUM,
    RUN_KEY,
    SCRIPTS,
    STARTUP_APPROVED_ENABLED,
    STARTUP_APPROVED_RUN_KEY,
    UPDATE_PAYLOAD,
    UPDATE_STAGING,
    AutostartEntry,
    RestartManager,
    assert_custom_action_ran,
    autostart_entries,
    install_run,
    installed_suite_products,
    kill_installed_hole_processes,
    loaded_user_hives,
    log_dir,
    log_gained,
    plant_update_leftovers,
    read_autostart_entry,
    run_ps,
    running_hole_processes,
    service_pid,
    take_log_baseline,
    uninstall_msi,
    write_autostart_entry,
)
from support import e2e_environment, gsudo_environment, msi_path  # noqa: F401 (fixtures)

pytestmark = pytest.mark.system_wide

START_DETACHED = SCRIPTS / "start-detached.ps1"

# What `hole end-processes` logs when it ends every process it should (`log_end_processes` and `services_left`,
# crates/hole/src/cli.rs), with how many it counted, and what each of its failure lines starts with
# (`end_processes_failure`).
END_PROCESSES_DONE = re.compile(
    r"(?P<exited>\d+) other process(?:es)? running this executable ha(?:s|ve) exited;"
    r" process ids of the service, not ended:"
)
END_PROCESSES_FAILED = (
    "could not end the processes running this executable",
    "ended what it could of the processes running this executable",
)

# What `hole remove-autostart` logs, with how many values it deleted (`Summary`,
# crates/bridge/src/platform/windows/autostart_entries.rs), and how the line goes on when it missed some (`RemoveError`).
REMOVE_AUTOSTART_DONE = re.compile(
    r"deleted (?P<deleted>\d+) start-on-login values from \d+ registry roots(?P<missed>; others may remain.*)?"
)


def _creation_time(handle) -> int:
    """The creation time of the process `handle` is open on, as a `FILETIME`: exact, where pywin32 rounds it."""
    import ctypes  # Windows only
    from ctypes import wintypes

    times = [wintypes.FILETIME() for _ in range(4)]
    if not ctypes.windll.kernel32.GetProcessTimes(wintypes.HANDLE(int(handle)), *map(ctypes.byref, times)):
        raise ctypes.WinError()
    return (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime


class Dashboard:
    """A dashboard process, held open by this test from before the uninstall to after it.

    The handle reads the process's own token and exit, and keeps its id from naming another process meanwhile. It is
    opened by the id a listing gave, and is the dashboard only if its creation time is the one listed with that id.
    """

    def __init__(self, pid: int, created: int):
        import pywintypes  # Windows only
        import win32api
        import win32con

        self.pid = pid
        try:
            self._handle = win32api.OpenProcess(
                win32con.PROCESS_QUERY_LIMITED_INFORMATION | win32con.SYNCHRONIZE, False, pid
            )
        except pywintypes.error as e:
            raise AssertionError(f"the dashboard (pid {pid}) could not be opened: it is not running") from e
        opened = _creation_time(self._handle)
        assert opened == created, (
            f"pid {pid} is another process than the dashboard listed with it (created {opened}, not {created}):"
            " the dashboard exited before it was opened"
        )

    def is_elevated(self) -> bool:
        """Whether its token has Administrators enabled."""
        import win32security  # Windows only

        token = win32security.OpenProcessToken(self._handle, win32security.TOKEN_QUERY)
        groups = win32security.GetTokenInformation(token, win32security.TokenGroups)
        return any(
            win32security.ConvertSidToStringSid(sid) == ADMINISTRATORS_SID
            and attributes & win32security.SE_GROUP_ENABLED
            for sid, attributes in groups
        )

    def exited_at(self) -> datetime | None:
        """When it exited, `None` while it runs."""
        import win32event  # Windows only
        import win32process

        if win32event.WaitForSingleObject(self._handle, 0) != win32event.WAIT_OBJECT_0:
            return None
        return win32process.GetProcessTimes(self._handle)["ExitTime"]


class Launch(Enum):
    """How the dashboard that is open at the uninstall was started."""

    INSTALLER = "installer"
    BY_HAND = "by-hand"


def dashboards_of_the_installer() -> list[Dashboard]:
    """The dashboards `LaunchApp` started."""
    bridge = service_pid()
    listed = [p for p in running_hole_processes() if p.pid != bridge]
    unread = [str(p) for p in listed if p.created is None]
    assert not unread, f"the creation time of a dashboard could not be read: {unread}"
    dashboards = [Dashboard(p.pid, p.created) for p in listed if p.created is not None]
    assert dashboards, "the installer's LaunchApp left no dashboard running"
    return dashboards


def start_dashboard_by_hand(environment: dict[str, str], scratch: Path) -> Dashboard:
    """Open the installed dashboard as the signed-in person does, not elevated."""
    result = scratch / "start-detached.json"
    code = run_ps(
        RUN_AT_MEDIUM,
        {"Script": str(START_DETACHED)},
        env={
            **environment,
            "HOLE_START_DETACHED_EXE": str(BIN_DIR / "hole.exe"),
            "HOLE_START_DETACHED_RESULT": str(result),
        },
        timeout_seconds=HOLE_CLI_TIMEOUT_SECONDS,
        phase="starting the dashboard in the de-elevated child",
    )
    assert result.is_file(), f"the de-elevated child recorded no start (the launcher exited {code}): see above"
    record = json.loads(result.read_text(encoding="utf-8"))
    return Dashboard(record["pid"], record["created"])


@pytest.mark.parametrize("restart_manager", list(RestartManager), ids=lambda rm: f"restart-manager-{rm.value}")
@pytest.mark.parametrize("launch", list(Launch), ids=lambda launch: launch.value)
def test_uninstall_leaves_no_hole_process_running(
    msi_path: Path,
    gsudo_environment: dict[str, str],
    request: pytest.FixtureRequest,
    launch: Launch,
    restart_manager: RestartManager,
):
    stem = f"msi-uninstall-{launch.value}-rm-{restart_manager.value}"
    uninstall_log = log_dir() / f"{stem}-uninstall.log"
    with install_run(
        request,
        msi_path,
        install_log=log_dir() / f"{stem}-install.log",
        uninstall_log=log_dir() / f"{stem}-cleanup.log",
        restart_manager=restart_manager,
        the_test_uninstalls=True,
    ) as (product_code,):
        match launch:
            case Launch.INSTALLER:
                dashboards = dashboards_of_the_installer()
                assert all(d.is_elevated() for d in dashboards), "the dashboard LaunchApp opened is not elevated"
            case Launch.BY_HAND:
                kill_installed_hole_processes()
                # Not `tmp_path`: the de-elevated child cannot write a folder this elevated process made with mode 0o700.
                scratch = log_dir() / "uninstall" / re.sub(r"[^\w.-]+", "_", request.node.name)
                shutil.rmtree(scratch, ignore_errors=True)
                scratch.mkdir(parents=True)
                dashboards = [start_dashboard_by_hand(gsudo_environment, scratch)]
                assert not dashboards[0].is_elevated(), "the dashboard opened by hand is elevated"
        running = running_hole_processes()
        print(
            f"running before the uninstall: {[str(p) for p in running]}; the dashboard: {[d.pid for d in dashboards]}"
        )

        check = restart_manager.checked_uninstall(uninstall_log, tests_passed=True)
        cli_log = take_log_baseline(CLI_LOG)
        started = datetime.now(timezone.utc)
        uninstall_msi(product_code, uninstall_log, restart_manager.properties)
        if check is not None:
            check()
        # The teardown uninstalls whatever is left, so a failed uninstall shows only here.
        assert not installed_suite_products((product_code,)), f"the uninstall left the product; see {uninstall_log}"

        # `EndProcesses` is `Return="ignore"`: only its log says whether it ended what it should.
        assert_custom_action_ran(uninstall_log, "EndProcesses")
        gained = log_gained(cli_log)
        done = END_PROCESSES_DONE.search(gained)
        assert done, f"`hole end-processes` logged no success to {CLI_LOG}:\n{gained}"
        # With Restart Manager on, it may close the dashboard before `EndProcesses` runs.
        if restart_manager is RestartManager.OFF:
            assert int(done["exited"]) >= len(dashboards), (
                f"`hole end-processes` counted fewer exits than the {len(dashboards)} dashboards: {done[0]}"
            )
        failed = [line for line in gained.splitlines() if any(failure in line for failure in END_PROCESSES_FAILED)]
        assert not failed, f"`hole end-processes` logged a failure to {CLI_LOG}: {failed}"

        survivors = running_hole_processes()
        assert not survivors, f"Hole processes outlived the uninstall: {[str(p) for p in survivors]}"
        # A dashboard that exited on its own before the uninstall began would make the check above pass for nothing.
        for dashboard in dashboards:
            exited = dashboard.exited_at()
            assert exited is not None and exited >= started, (
                f"the dashboard (pid {dashboard.pid}) exited at {exited}, before the uninstall began at {started}"
            )


# Update leftovers =====================================================================================================


def install_folder_entries() -> list[str]:
    """Every file and folder in the install folder, by its path from there. Empty when there is no such folder."""
    return sorted(str(path.relative_to(INSTALL_DIR)) for path in INSTALL_DIR.rglob("*"))


def test_uninstall_leaves_no_file_an_update_left(msi_path: Path, request: pytest.FixtureRequest):
    """Nothing is left in the install folder, nor the folder itself, however many updates came before.

    One leftover is the image of the dashboard `LaunchApp` started, as after a real update: `hole.exe` is renamed aside
    under that dashboard, and a copy takes its place.
    """
    stem = "msi-uninstall-update-leftovers"
    uninstall_log = log_dir() / f"{stem}-uninstall.log"
    with install_run(
        request,
        msi_path,
        install_log=log_dir() / f"{stem}-install.log",
        uninstall_log=log_dir() / f"{stem}-cleanup.log",
        restart_manager=RestartManager.OFF,
        the_test_uninstalls=True,
    ) as (product_code,):
        dashboards = dashboards_of_the_installer()
        planted = plant_update_leftovers()
        in_use = BIN_DIR / "hole.exe.old-0.0.3"
        (BIN_DIR / "hole.exe").rename(in_use)
        shutil.copy2(in_use, BIN_DIR / "hole.exe")
        print(f"the install folder before the uninstall: {install_folder_entries()}")
        assert all(path.exists() for path in [*planted, in_use]), install_folder_entries()
        assert all(dashboard.exited_at() is None for dashboard in dashboards), "a dashboard exited before the uninstall"
        # The image of a running process cannot be deleted: the dashboard runs this leftover.
        with pytest.raises(PermissionError):
            in_use.unlink()

        uninstall_msi(product_code, uninstall_log, RestartManager.OFF.properties)

        assert not INSTALL_DIR.exists(), f"the uninstall left {INSTALL_DIR}: {install_folder_entries()}"


def test_uninstall_leaves_the_files_a_person_put_there(msi_path: Path, request: pytest.FixtureRequest):
    """What an update did not write stays, beside leftovers that go."""
    stem = "msi-uninstall-person-files"
    uninstall_log = log_dir() / f"{stem}-uninstall.log"
    with install_run(
        request,
        msi_path,
        install_log=log_dir() / f"{stem}-install.log",
        uninstall_log=log_dir() / f"{stem}-cleanup.log",
        restart_manager=RestartManager.OFF,
        the_test_uninstalls=True,
    ) as (product_code,):
        plant_update_leftovers()
        folders = [UPDATE_STAGING, UPDATE_PAYLOAD]
        # Some are close to the names an update writes, so an uninstall that deletes too much is seen.
        persons = [
            INSTALL_DIR / "notes.txt",
            BIN_DIR / "notes.txt",
            BIN_DIR / "notes.txt.old-0.0.1",
            BIN_DIR / "hole.exe.old",
            BIN_DIR / "NOTICES.md.old-backup",
            BIN_DIR / "NOTICES.md.old-mine",
            BIN_DIR / "NOTICES.md.old-2024-backup",
            BIN_DIR / "myhole.exe.old-0.0.1",
            UPDATE_STAGING / "notes.txt",
            UPDATE_PAYLOAD / "notes.txt",
            UPDATE_PAYLOAD / "hole-mine-windows-amd64.zip",
            UPDATE_PAYLOAD / "archive.zip",
        ]
        for path in persons:
            path.write_bytes(b"a person's file")
        try:
            uninstall_msi(product_code, uninstall_log, RestartManager.OFF.properties)

            expected = sorted(str(path.relative_to(INSTALL_DIR)) for path in [BIN_DIR, *folders, *persons])
            assert install_folder_entries() == expected, install_folder_entries()
        finally:
            # The teardown checks that the install folder is gone. Anything else in it is the teardown's to report.
            for path in persons:
                path.unlink(missing_ok=True)
            for folder in (*folders, BIN_DIR, INSTALL_DIR):
                if folder.is_dir() and not any(folder.iterdir()):
                    folder.rmdir()


# Start at Login =======================================================================================================


def key_exists(root: int, path: str) -> bool:
    import winreg  # Windows only

    try:
        winreg.CloseKey(winreg.OpenKey(root, path))
    except FileNotFoundError:
        return False
    return True


def own_sid() -> str:
    """The SID of the account this test runs as: its hive is `HKEY_CURRENT_USER`."""
    import win32api  # Windows only
    import win32security

    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    return win32security.ConvertSidToStringSid(win32security.GetTokenInformation(token, win32security.TokenUser)[0])


@contextmanager
def another_signed_in_account() -> Iterator[str]:
    """A local standard account made for the test, signed in as far as its registry goes: its hive is loaded under
    `HKEY_USERS` until the end, as a signed-in person's is. Yields its SID; the account and its profile are deleted
    after.
    """
    import pywintypes  # Windows only
    import win32net
    import win32netcon
    import win32profile
    import win32security

    name = f"holetest{secrets.token_hex(3)}"
    password = secrets.token_urlsafe(24) + "aA1!"
    win32net.NetUserAdd(
        None,
        1,
        {"name": name, "password": password, "priv": win32netcon.USER_PRIV_USER, "flags": win32netcon.UF_SCRIPT},
    )
    sid = None
    try:
        sid = win32security.ConvertSidToStringSid(win32security.LookupAccountName(None, name)[0])
        token = win32security.LogonUser(
            name, ".", password, win32security.LOGON32_LOGON_INTERACTIVE, win32security.LOGON32_PROVIDER_DEFAULT
        )
        try:
            profile = win32profile.LoadUserProfile(token, {"UserName": name, "Flags": win32profile.PI_NOUI})
            try:
                yield sid
            finally:
                win32profile.UnloadUserProfile(token, profile)
        finally:
            token.Close()
    finally:
        if sid is not None:
            try:
                win32profile.DeleteProfile(sid)
            except pywintypes.error as e:
                print(f"the profile of {name} ({sid}) could not be deleted: {e}")
        win32net.NetUserDel(None, name)


def test_uninstall_deletes_every_start_on_login_entry(
    msi_path: Path,
    e2e_environment: dict[str, str],
    request: pytest.FixtureRequest,
):
    """No account keeps a start-on-login entry after an uninstall: the person's, an elevated app's, another signed-in
    account's that turned the setting off again.

    The person's is written by the dashboard, not elevated (`system-specs/start-on-login.spec.ts`). The other two are
    written here in the form the person's is checked to have: the dashboard cannot be driven elevated (the WebView2
    host refuses WebDriver at High integrity, `run-at-medium.ps1`), nor as another account.
    """
    import winreg  # Windows only

    stem = "msi-uninstall-autostart"
    uninstall_log = log_dir() / f"{stem}-uninstall.log"
    with (
        install_run(
            request,
            msi_path,
            install_log=log_dir() / f"{stem}-install.log",
            uninstall_log=log_dir() / f"{stem}-cleanup.log",
            restart_manager=RestartManager.OFF,
            the_test_uninstalls=True,
        ) as (product_code,),
        another_signed_in_account() as other,
    ):
        # The installer's dashboard holds the single-instance lock the WebDriver's one would forward to.
        kill_installed_hole_processes()
        assert autostart_entries() == [], "an entry is set before the dashboard turns Start at Login on"
        # The plugin writes the second value only where Windows has made its key.
        approved_key = key_exists(winreg.HKEY_CURRENT_USER, STARTUP_APPROVED_RUN_KEY)
        code = run_ps(
            RUN_AT_MEDIUM,
            {"Script": str(E2E_MEDIUM)},
            env={
                **e2e_environment,
                "HOLE_TEST_APP_PATH": str(BIN_DIR / "hole.exe"),
                "HOLE_E2E_SUITE": "start-on-login",
            },
            timeout_seconds=DASHBOARD_E2E_TIMEOUT_SECONDS,
            phase="turning Start at Login on from the dashboard",
        )
        assert code == 0, f"turning Start at Login on from the dashboard failed (exit {code})"
        person = read_autostart_entry(winreg.HKEY_CURRENT_USER)
        assert person == AutostartEntry(
            (AUTOSTART_RUN_VALUE, winreg.REG_SZ),
            (STARTUP_APPROVED_ENABLED, winreg.REG_BINARY) if approved_key else None,
        ), (
            f"the dashboard did not write the entry this suite writes for other accounts: {person}; {autostart_entries()}"
        )
        # Not elevated: an elevated app writes HKLM.
        assert read_autostart_entry(winreg.HKEY_LOCAL_MACHINE) == AutostartEntry(None, None), autostart_entries()

        write_autostart_entry(winreg.HKEY_LOCAL_MACHINE)
        assert other in loaded_user_hives(), f"the other account's hive is not loaded: {loaded_user_hives()}"
        write_autostart_entry(winreg.HKEY_USERS, other + "\\", turned_off=True)
        before = autostart_entries()
        print(f"start-on-login entries before the uninstall: {before}")
        run, approved = rf"{RUN_KEY}\{AUTOSTART_NAME}", rf"{STARTUP_APPROVED_RUN_KEY}\{AUTOSTART_NAME}"
        assert sorted(before) == sorted([
            rf"HKLM\{run}",
            rf"HKLM\{approved}",
            rf"HKU\{own_sid()}\{run}",
            *([rf"HKU\{own_sid()}\{approved}"] if approved_key else []),
            rf"HKU\{other}\{approved}",
        ]), before

        cli_log = take_log_baseline(CLI_LOG)
        uninstall_msi(product_code, uninstall_log, RestartManager.OFF.properties)

        assert other in loaded_user_hives(), "the other account's hive was unloaded during the uninstall"
        left = autostart_entries()
        assert not left, f"start-on-login entries outlived the uninstall: {left}"

        # Both runs are `Return="ignore"`: only their log says whether they missed any.
        assert_custom_action_ran(uninstall_log, "RemoveAutostart")
        assert_custom_action_ran(uninstall_log, "RemoveAutostartAgain")
        gained = log_gained(cli_log)
        # Each run logs once as `hole::cli` and again as the relay of its stderr.
        runs = list(re.finditer(r"hole::cli: " + REMOVE_AUTOSTART_DONE.pattern, gained))
        assert len(runs) == 2, f"`hole remove-autostart` did not log two runs to {CLI_LOG}:\n{gained}"
        # Nothing writes an entry back here, so the first run deletes them all and the second finds none.
        assert not any(run["missed"] for run in runs) and [int(run["deleted"]) for run in runs] == [len(before), 0], (
            f"`hole remove-autostart` did not log that its first run deleted the {len(before)} values, its second none, "
            f"and neither missed any: {[run[0] for run in runs]}"
        )
