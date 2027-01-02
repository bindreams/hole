"""The installed macOS bridge's footprint and its teardown.

One teardown serves the install e2e's fixture and the CI cleanup step that follows it, which must still run when a
step timeout killed pytest before the fixture's own teardown: `uv run --directory dmg-installer cleanup-installed-bridge`.
It removes the bridge, its files and the `hole` group, which the later hole lanes would meet. The app in /Applications
and the accounts and shared folders of the cases are removed by their own fixtures alone.
"""

import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

# Mirrors `crates/bridge/src/platform/macos.rs`, `hole_common::protocol::default_bridge_socket_path` and
# `hole_bridge::group::GROUP_NAME`.
LAUNCHD_LABEL = "com.hole.bridge"
LAUNCHD_NO_SUCH_SERVICE = 113
# What `launchctl bootout` exits with for a stop that launchd is still carrying out (`EINPROGRESS`).
LAUNCHD_STOP_IN_PROGRESS = 36
HELPER_PATH = Path("/Library/PrivilegedHelperTools/com.hole.bridge")
PLIST_PATH = Path("/Library/LaunchDaemons/com.hole.bridge.plist")
SOCKET_PATH = Path("/var/run/hole-bridge.sock")
GROUP = "hole"
# What `hole bridge uninstall` is expected to remove.
INSTALL_PATHS = [HELPER_PATH, PLIST_PATH, SOCKET_PATH, Path("/Library/Application Support/Hole"), Path("/var/run/hole")]
# What the install and the running bridge write that `uninstall` leaves.
SERVICE_DIRS = [Path("/var/log/hole"), Path("/var/db/hole")]


def sudo(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["sudo", "-n", *args], capture_output=True, text=True)


def describe(r: subprocess.CompletedProcess[str]) -> str:
    return f"exit {r.returncode}\n--- stdout ---\n{r.stdout}\n--- stderr ---\n{r.stderr}"


def bridge_log(lines: int | None = None) -> str:
    """What the installed bridge wrote under /var/log/hole: all of it, or the last `lines` of each file."""
    start = str(lines) if lines is not None else "+1"
    r = sudo("sh", "-c", 'for f in /var/log/hole/*; do echo "=== $f"; tail -n "$1" "$f"; done', "sh", start)
    return r.stdout + r.stderr


def job_state(job: str) -> str:
    """The `state` line of a `launchctl print` dump."""
    state = re.search(r"^\s*state = (.*)$", job, re.MULTILINE)
    return state.group(1).strip() if state is not None else "unknown"


class JobReadError(Exception):
    """`launchctl print` neither showed the bridge's job nor said that launchd has none."""


def read_job_loaded() -> str | None:
    """The bridge's launchd job as `launchctl print` shows it, `None` when launchd has none. Raises `JobReadError`."""
    r = sudo("launchctl", "print", f"system/{LAUNCHD_LABEL}")
    if r.returncode == LAUNCHD_NO_SUCH_SERVICE:
        return None
    if r.returncode != 0:
        raise JobReadError(f"`launchctl print system/{LAUNCHD_LABEL}` gave no answer: {describe(r)}")
    return r.stdout


class GroupReadError(Exception):
    """`dscl` did not list the local groups in the shape `group_exists` reads."""


def group_exists() -> bool:
    """Whether the local directory node has the group (`dscl . -list /Groups`).

    Not `getgrnam`: on a runner it still answered for `hole` after `dseditgroup -o delete` had removed it. Raises
    `GroupReadError` unless the listing holds `staff` and `admin`, which every Mac has.
    """
    r = subprocess.run(["dscl", ".", "-list", "/Groups"], capture_output=True, text=True)
    groups = {line.strip() for line in r.stdout.splitlines()}
    if r.returncode != 0 or not {"staff", "admin"} <= groups:
        raise GroupReadError(f"`dscl . -list /Groups` listed no staff and admin: {describe(r)}")
    return GROUP in groups


@dataclass(frozen=True)
class Preexisting:
    """What a teardown leaves alone because it was there before the install."""

    dirs: frozenset[Path]
    group: bool

    @classmethod
    def snapshot(cls) -> "Preexisting":
        return cls(frozenset(d for d in [*INSTALL_PATHS, *SERVICE_DIRS] if d.exists()), group_exists())

    @classmethod
    def nothing(cls) -> "Preexisting":
        return cls(frozenset(), False)


def _unload_job(problems: list[str]) -> None:
    """Have launchd drop the bridge's job if it still has it, and return once it has, or has refused. Raises `JobReadError`."""
    if read_job_loaded() is not None:
        r = sudo("launchctl", "bootout", f"system/{LAUNCHD_LABEL}")
        if r.returncode not in (0, LAUNCHD_STOP_IN_PROGRESS) and read_job_loaded() is not None:
            # A refused stop: the job may never go.
            problems.append(f"launchctl bootout failed: {describe(r)}")
            return
    # launchd unloads the job asynchronously and announces nothing, and the bridge removes its socket as it exits:
    # re-read the job until it is gone. The CI step timeout bounds a job that never goes.
    last_state = None
    while (job := read_job_loaded()) is not None:
        if (state := job_state(job)) != last_state:
            print(f"waiting for {LAUNCHD_LABEL} to unload; launchd state: {state}", file=sys.stderr, flush=True)
            last_state = state

        time.sleep(1)


def _delete_group(problems: list[str]) -> None:
    """Delete the `hole` group if it is there. Raises `GroupReadError`."""
    if not group_exists():
        return
    r = sudo("dseditgroup", "-o", "delete", GROUP)
    if group_exists():
        problems.append(f"group {GROUP} still exists after its deletion: {describe(r)}")


def tear_down(hole: Path | None, preexisting: Preexisting) -> list[str]:
    """Uninstall the bridge with `hole` (when there is one), then remove whatever remains of it.

    Returns what went wrong; a removal that failed or left something behind is reported, never ignored.
    """
    problems = []
    if hole is not None:
        r = sudo(str(hole), "bridge", "uninstall")
        if r.returncode != 0:
            problems.append(f"hole bridge uninstall failed: {describe(r)}")

    try:
        _unload_job(problems)
    except JobReadError as e:
        problems.append(str(e))

    if hole is not None:
        status = sudo(str(hole), "bridge", "status")
        if status.returncode != 2:
            problems.append(f"bridge still installed after uninstall: {describe(status)}")
        left = [p for p in INSTALL_PATHS if p.exists()]
        if left:
            problems.append(f"uninstall left files behind: {left}")

    # Fallback for an uninstall that failed or never ran.
    removable = [p for p in [*INSTALL_PATHS, *SERVICE_DIRS] if p not in preexisting.dirs]
    r = sudo("rm", "-rf", *map(str, removable))
    if r.returncode != 0:
        problems.append(f"rm -rf {removable} failed: {describe(r)}")
    remaining = [p for p in removable if p.exists()]
    if remaining:
        problems.append(f"still there after removal: {remaining}")
    if not preexisting.group:
        try:
            _delete_group(problems)
        except GroupReadError as e:
            problems.append(str(e))
    return problems


def main() -> int:
    """CI cleanup after the install e2e: print the bridge's log, then tear down. Exit 1 if anything went wrong."""
    print(bridge_log())
    problems = tear_down(HELPER_PATH if HELPER_PATH.exists() else None, Preexisting.nothing())
    for problem in problems:
        print(f"::error::{problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
