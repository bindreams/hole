"""The installed macOS product as the install e2e's modules reach it: the install, the root that installs it, and the
people who use it.

Each module installs the bridge for itself (`install_bridge`) from a copy of the built app in /Applications
(`conftest.applications_app`), so a module that breaks the bridge cannot change what the next one meets. Where a
person types their password into the First-Time Setup's osascript prompt, the module runs the same `hole bridge install`
under `sudo -n`; both run it as root with `SUDO_USER` naming the person.
"""

import os
import re
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import pytest
from connect_journey import report_teardown_failure

from dmg_installer.installed_bridge import (
    GROUP,
    HELPER_PATH,
    LAUNCHD_LABEL,
    PLIST_PATH,
    SOCKET_PATH,
    Preexisting,
    bridge_log,
    describe,
    job_state,
    sudo,
    tear_down,
)

# JSON for `BridgeRequest::Status`, `SetLockdown` and `Unblock` (`hole_common::protocol::BridgeRequest`).
STATUS_REQUEST = '"Status"'
UNBLOCK_REQUEST = '"Unblock"'


def lockdown_request(enabled: bool) -> str:
    return f'{{"SetLockdown":{{"enabled":{"true" if enabled else "false"}}}}}'


# What launchd says ====================================================================================================


def read_job() -> str:
    """The bridge's launchd job as `launchctl print` shows it."""
    r = sudo("launchctl", "print", f"system/{LAUNCHD_LABEL}")
    if r.returncode != 0:
        pytest.fail(
            f"cannot read the bridge's launchd job: {describe(r)}\n=== bridge log ===\n{bridge_log()}", pytrace=False
        )
    return r.stdout


def job_exit(job: str) -> str | None:
    """How launchd records the job's last end, `None` while it has not ended, which includes a job with no exit record yet."""
    if (killed := re.search(r"last terminating signal = (.*)", job)) is not None:
        return f"terminated by signal: {killed.group(1).strip()}"
    if (code := re.search(r"last exit code = (.*)", job)) is None or "never exited" in code.group(1):
        return None
    return f"exit code {code.group(1).strip()}"


def job_program(job: str) -> str | None:
    """The executable launchd runs for the job."""
    program = re.search(r"^\s*program = (.*)$", job, re.MULTILINE)
    return program.group(1).strip() if program is not None else None


def job_runs(job: str) -> int:
    """How many times launchd has started the job (`runs = N`)."""
    runs = re.search(r"^\s*runs = (\d+)\s*$", job, re.MULTILINE)
    if runs is None:
        pytest.fail(f"`launchctl print` shows no `runs = N` line:\n{job}", pytrace=False)
    return int(runs.group(1))


def emit(request: pytest.FixtureRequest, text: str) -> None:
    """Write to stderr past pytest's capture, which drops it on an interrupt and a SIGKILL never flushes."""
    capture = request.config.pluginmanager.getplugin("capturemanager")
    with capture.global_and_fixture_disabled():
        print(text, file=sys.stderr, flush=True)


def record(*command: str) -> str:
    """What `command` printed and how it exited, for the log: its output is read by no check."""
    r = subprocess.run(command, capture_output=True, text=True, errors="replace")
    return f"$ {' '.join(command)}    (exit {r.returncode})\n{r.stdout}{r.stderr}"


# Who runs `hole` ======================================================================================================


@dataclass
class Bridge:
    """Root, running the installed app's `hole`."""

    hole: Path

    def run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return sudo(str(self.hole), *args)

    def report(self, what: str, result: subprocess.CompletedProcess[str]) -> str:
        return f"{what}: {describe(result)}\n=== bridge log ===\n{bridge_log()}"

    def fail(self, what: str, result: subprocess.CompletedProcess[str]) -> None:
        pytest.fail(self.report(what, result), pytrace=False)


def socket_refusal() -> str | None:
    """How this process's own connect to the bridge's socket goes: `None` when it is accepted, else the error."""
    import socket  # `AF_UNIX`: the modules are collected on every platform

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        try:
            s.connect(str(SOCKET_PATH))
        except OSError as e:
            return f"{type(e).__name__}: {e}"
    return None


@dataclass
class Person:
    """The user who installed the product, running its `hole` as themselves: not root, in a process that started
    before the install made them a member of `hole`, as the app a person has open when they press Install is."""

    hole: Path
    # How this process's own connect to the socket went after the last command: `None` is accepted.
    refusal: str | None = None

    def run(self, *args: str) -> subprocess.CompletedProcess[str]:
        result = subprocess.run([str(self.hole), *args], capture_output=True, text=True, errors="replace")
        self.refusal = socket_refusal()
        return result

    def report(self, what: str, result: subprocess.CompletedProcess[str]) -> str:
        connect = "accepted" if self.refusal is None else f"refused: {self.refusal}"
        return (
            f"as {current_user()}, not root: {what}: {describe(result)}\n"
            f"this process's own connect to {SOCKET_PATH} after the command was {connect}\n"
            f"=== bridge log ===\n{bridge_log()}"
        )


@dataclass
class Account:
    """Another account on the machine, running the installed `hole` as itself with the groups its login would give it
    (`sudo -u`)."""

    name: str
    hole: Path

    def run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return sudo("-u", self.name, "-H", str(self.hole), *args)

    def report(self, what: str, result: subprocess.CompletedProcess[str]) -> str:
        return f"as {self.name}: {what}: {describe(result)}\n=== bridge log ===\n{bridge_log()}"


def current_user() -> str:
    import pwd  # POSIX only: the modules are collected on every platform

    return pwd.getpwuid(os.geteuid()).pw_name


def is_member(user: str, group: str) -> bool:
    """Whether the account database counts `user` in `group` now (`dsmemberutil checkmembership`)."""
    r = subprocess.run(
        ["dsmemberutil", "checkmembership", "-U", user, "-G", group], capture_output=True, text=True, errors="replace"
    )
    answer = r.stdout.strip()
    if r.returncode != 0 or answer not in ("user is a member of the group", "user is not a member of the group"):
        pytest.fail(f"`dsmemberutil checkmembership -U {user} -G {group}` gave no answer: {describe(r)}", pytrace=False)
    return answer == "user is a member of the group"


def send(hole: Bridge | Person | Account, request: str, folder: Path) -> subprocess.CompletedProcess[str]:
    """`hole bridge ipc-send` of `request`, the JSON of a `BridgeRequest`, as `hole` runs it. The menu bar app sends
    the same requests over the same socket. `folder` must be one the runner of `hole` can read and write."""
    # `ipc-send` deletes its request file, so it is written for every send.
    file = folder / "request.json"
    file.write_text(request, encoding="utf-8")
    file.chmod(0o666)
    return hole.run("bridge", "ipc-send", "--request-file", str(file))


def person_view(request: pytest.FixtureRequest, person: Person, folder: Path) -> None:
    """Fail unless `person` is who the test is about: not root, and a member of `hole` by the account database. Print
    what this process's groups hold, which says whether the membership reached a process older than it."""
    import grp  # POSIX only

    user = current_user()
    assert os.geteuid() != 0, "the test runs as root, so it cannot show what a person who is not root meets"
    assert is_member(user, GROUP), (
        f"{user} is not a member of `{GROUP}` after the install, which adds the installing user"
    )
    gid = grp.getgrnam(GROUP).gr_gid
    status = send(person, STATUS_REQUEST, folder)
    emit(
        request,
        "\n".join([
            f"=== {user}, not root, after the install made them a member of `{GROUP}` (gid {gid}) ===",
            f"this process's groups (os.getgroups): {os.getgroups()}; holds {GROUP}: {gid in os.getgroups()}",
            record("id"),
            record("ls", "-l", str(SOCKET_PATH)),
            f"a Status from {user}: {describe(status)}",
            f"this process's own connect to {SOCKET_PATH}: {person.refusal or 'accepted'}",
        ]),
    )


# The install ==========================================================================================================


def wait_until_answering(request: pytest.FixtureRequest, bridge: Bridge, folder: Path, runs_before: int | None) -> None:
    """Re-send a Status until the installed bridge answers it.

    With `runs_before`, launchd's start count before a restart: the answer counts only from the start after it, and a
    second start after it means the restarted bridge ended. Without it, a job that has ended at all fails.
    """
    last_report = None
    while True:
        job = read_job()
        if runs_before is None:
            # A bridge that exited (a launchd job with KeepAlive restarts it) will not answer: fail with its log.
            if (exit_code := job_exit(job)) is not None:
                pytest.fail(
                    f"the installed bridge exited ({exit_code}) before answering:\n{job}\n=== bridge log ===\n"
                    f"{bridge_log()}",
                    pytrace=False,
                )
            started = True
        else:
            runs = job_runs(job)
            if runs > runs_before + 1:
                pytest.fail(
                    f"launchd started the bridge {runs - runs_before} times after the restart: the restarted bridge "
                    f"ended ({job_exit(job)}):\n{job}\n=== bridge log ===\n{bridge_log()}",
                    pytrace=False,
                )
            started = runs == runs_before + 1
        if started:
            r = send(bridge, STATUS_REQUEST, folder)
            if r.returncode == 0:
                return
        # A step timeout kills this process before teardown, so print evidence as it changes.
        report = f"=== bridge not ready; launchd state: {job_state(job)}; started since: {started}"
        if report != last_report:
            emit(request, report)
            last_report = report
        # Readiness is a Status round trip no event announces (`bridge run --service`, the launchd job, rejects
        # `--ready-notify`); re-poll until it answers. The CI step timeout bounds a bridge that never does.
        time.sleep(0.5)


def restart_bridge(request: pytest.FixtureRequest, bridge: Bridge, folder: Path) -> None:
    """Have launchd stop the bridge and start it again (`launchctl kickstart -k`), as an update or a crash does, and
    return once the new bridge answers."""
    runs_before = job_runs(read_job())
    r = sudo("launchctl", "kickstart", "-k", f"system/{LAUNCHD_LABEL}")
    if r.returncode != 0:
        bridge.fail("launchctl kickstart -k failed", r)
    wait_until_answering(request, bridge, folder, runs_before)


@contextmanager
def install_bridge(request: pytest.FixtureRequest, app: Path, folder: Path) -> Iterator[Bridge]:
    """Install `app`'s bridge as root, wait until it answers, and uninstall it at the end.

    `folder` is one root and the person can both read and write.
    """
    leftovers = [p for p in (HELPER_PATH, PLIST_PATH, SOCKET_PATH) if p.exists()]
    if leftovers:
        pytest.fail(f"refusing to install over an existing Hole bridge: {leftovers}", pytrace=False)
    preexisting = Preexisting.snapshot()
    b = Bridge(hole=app / "Contents" / "MacOS" / "hole")
    log_dir = folder / "install-log"
    user_data_dir = Path.home() / "Library" / "Application Support" / "hole"
    ready = False
    try:
        # The arguments the GUI's install runs (`setup::elevated_bridge_args`).
        r = b.run("bridge", "install", "--log-dir", str(log_dir), "--repair-user-data-dir", str(user_data_dir))
        if r.returncode != 0:
            b.fail("hole bridge install failed", r)
        wait_until_answering(request, b, folder, None)
        job = read_job()
        if job_program(job) != str(HELPER_PATH):
            pytest.fail(
                f"the bridge runs {job_program(job)!r}, not the installed copy {HELPER_PATH}:\n{job}\n"
                f"=== bridge log ===\n{bridge_log()}",
                pytrace=False,
            )
        ready = True
        yield b
    finally:
        log = bridge_log()  # before the teardown removes it
        problems = tear_down(b.hole, preexisting)
        if problems:
            report_teardown_failure("\n".join([*problems, f"=== bridge log ===\n{log}"]), primary_ok=ready)


# Fixtures for the modules: `from macos_install import bridge, person` =================================================


@pytest.fixture(scope="module")
def bridge(request: pytest.FixtureRequest, applications_app: Path, shared_folder: Path) -> Iterator[Bridge]:
    """The bridge installed from the app in /Applications, with no quarantine mark, for the module."""
    with install_bridge(request, applications_app, shared_folder) as b:
        yield b


@pytest.fixture(scope="module")
def person(request: pytest.FixtureRequest, bridge: Bridge, shared_folder: Path) -> Person:
    p = Person(bridge.hole)
    person_view(request, p, shared_folder)
    return p
