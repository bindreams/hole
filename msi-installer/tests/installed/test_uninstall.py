"""An uninstall leaves no Hole process running, whichever way the dashboard was started and the uninstall runs.

Each case installs for itself, leaves the dashboard running, uninstalls, and reads the process list. The dashboard is
the one the installer's `LaunchApp` opened (elevated here: the runner's shell is), or one a person opened by hand,
not elevated. The uninstall is `/quiet` with Restart Manager off, as the other modules' teardowns run it, or on, the
shipped default.
"""

import json
import re
import shutil
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

import pytest
from member import ADMINISTRATORS_SID
from support import (
    BIN_DIR,
    CLI_LOG,
    HOLE_CLI_TIMEOUT_SECONDS,
    RUN_AT_MEDIUM,
    SCRIPTS,
    RestartManager,
    assert_custom_action_ran,
    install_run,
    installed_suite_products,
    kill_installed_hole_processes,
    log_dir,
    log_gained,
    run_ps,
    running_hole_processes,
    service_pid,
    take_log_baseline,
    uninstall_msi,
)
from support import gsudo_environment, msi_path  # noqa: F401 (fixtures)

pytestmark = pytest.mark.system_wide

START_DETACHED = SCRIPTS / "start-detached.ps1"

# What `hole end-processes` logs when it ends every process it should (`handle_end_processes`, crates/hole/src/cli.rs),
# with how many it counted, and what each of its failure lines starts with (`end_processes_failure`).
END_PROCESSES_DONE = re.compile(
    r"(?P<exited>\d+) other process(?:es)? running this executable ha(?:s|ve) exited;"
    r" process ids of the service running it, not ended:"
)
END_PROCESSES_FAILED = (
    "could not end the processes running this executable",
    "ended what it could of the processes running this executable",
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
                bridge = service_pid()
                listed = [p for p in running_hole_processes() if p.pid != bridge]
                unread = [str(p) for p in listed if p.created is None]
                assert not unread, f"the creation time of a dashboard could not be read: {unread}"
                dashboards = [Dashboard(p.pid, p.created) for p in listed if p.created is not None]
                assert dashboards, "the installer's LaunchApp left no dashboard running"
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
