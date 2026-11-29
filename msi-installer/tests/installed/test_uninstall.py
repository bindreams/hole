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
    HOLE_CLI_TIMEOUT_SECONDS,
    RUN_AT_MEDIUM,
    SCRIPTS,
    RestartManager,
    install_run,
    kill_installed_hole_processes,
    log_dir,
    run_ps,
    running_hole_processes,
    service_pid,
    uninstall_msi,
)
from support import gsudo_environment, msi_path  # noqa: F401 (fixtures)

pytestmark = pytest.mark.system_wide

START_DETACHED = SCRIPTS / "start-detached.ps1"


class Dashboard:
    """A dashboard process, held open by this test from before the uninstall to after it.

    The handle reads the process's own token and exit, and keeps its id from naming another process meanwhile.
    """

    def __init__(self, pid: int):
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


def start_dashboard_by_hand(environment: dict[str, str], scratch: Path) -> int:
    """Open the installed dashboard as the signed-in person does, not elevated; return its process id."""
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
    return json.loads(result.read_text(encoding="utf-8"))["pid"]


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
                dashboards = [Dashboard(p.pid) for p in running_hole_processes() if p.pid != bridge]
                assert dashboards, "the installer's LaunchApp left no dashboard running"
                # The runner's shell is elevated, and so is what LaunchApp starts: this case is the elevated dashboard.
                assert all(d.is_elevated() for d in dashboards), "the dashboard LaunchApp opened is not elevated"
            case Launch.BY_HAND:
                kill_installed_hole_processes()
                # Not `tmp_path`: the de-elevated child cannot write a folder this elevated process made with mode 0o700.
                scratch = log_dir() / "uninstall" / re.sub(r"[^\w.-]+", "_", request.node.name)
                shutil.rmtree(scratch, ignore_errors=True)
                scratch.mkdir(parents=True)
                dashboards = [Dashboard(start_dashboard_by_hand(gsudo_environment, scratch))]
                assert not dashboards[0].is_elevated(), "the dashboard opened by hand is elevated"
        running = running_hole_processes()
        print(
            f"running before the uninstall: {[str(p) for p in running]}; the dashboard: {[d.pid for d in dashboards]}"
        )

        check = restart_manager.checked_uninstall(uninstall_log, tests_passed=True)
        started = datetime.now(timezone.utc)
        uninstall_msi(product_code, uninstall_log, restart_manager.properties)
        if check is not None:
            check()

        survivors = running_hole_processes()
        assert not survivors, f"Hole processes outlived the uninstall: {[str(p) for p in survivors]}"
        # A dashboard that exited on its own before the uninstall began would make the check above pass for nothing.
        for dashboard in dashboards:
            exited = dashboard.exited_at()
            assert exited is not None and exited >= started, (
                f"the dashboard (pid {dashboard.pid}) exited at {exited}, before the uninstall began at {started}"
            )
