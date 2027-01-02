"""The installed macOS product as the install e2e's modules reach it: the install, its service, and the people who use
it.

Each module installs the bridge for itself (`install_bridge`) from a copy of the app in /Applications
(`conftest.app_in_applications`), so a module that breaks the bridge cannot change what the next one meets. Where a
person types their password into the First-Time Setup's osascript prompt, the module runs the same `hole bridge install`
under `sudo -n`, which names the person in `SUDO_USER`. Whether osascript does is not measured:
`test_install_without_sudo_user.py` runs the install without it.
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
from app_requests import AppClient
from connect_journey import report_teardown_failure
from macos_report import failure, hide_server_address, record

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
    read_job_loaded,
    sudo,
    tear_down,
)

# What launchd says ====================================================================================================


def read_job() -> str:
    """The bridge's launchd job as `launchctl print` shows it. Fails the case when launchd has none."""
    job = read_job_loaded()
    if job is None:
        pytest.fail(failure("launchd does not have the bridge's job"), pytrace=False)
    return job


def job_exit(job: str) -> str | None:
    """How launchd records the job's last end, `None` while it has not ended."""
    if (killed := re.search(r"last terminating signal = (.*)", job)) is not None:
        return f"terminated by signal: {killed.group(1).strip()}"
    if (code := re.search(r"last exit code = (.*)", job)) is None or "never exited" in code.group(1):
        return None
    return f"exit code {code.group(1).strip()}"


def job_program(job: str) -> str | None:
    """The executable launchd runs for the job."""
    program = re.search(r"^\s*program = (.*)$", job, re.MULTILINE)
    return program.group(1).strip() if program is not None else None


def _job_number(job: str, name: str) -> int:
    found = re.search(rf"^\s*{name} = (\d+)\s*$", job, re.MULTILINE)
    assert found is not None, f"`launchctl print` shows no `{name} = N` line:\n{job}"
    return int(found.group(1))


def emit(text: str) -> None:
    """Write at once, so that a step timeout, which kills this process, leaves it in the log (the lane runs with `-s`)."""
    print(text, file=sys.stderr, flush=True)


# Who runs `hole` ======================================================================================================


@dataclass(frozen=True)
class User:
    """Someone on the machine, running the installed `hole` and the system's `curl`."""

    hole: Path
    # Who, for a report.
    who: str
    # What a command is run through to be theirs.
    through: tuple[str, ...]

    def command(self, *command: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [*self.through, *command], capture_output=True, text=True, encoding="utf-8", errors="replace"
        )

    def run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return self.command(str(self.hole), *args)

    def report(self, what: str, result: subprocess.CompletedProcess[str]) -> str:
        return failure(f"as {self.who}: {what}", result)

    def app(self, folder: Path) -> AppClient:
        """The app's requests as this user. `folder` is one that they and this process can write."""
        return AppClient(self, lambda *args: self.command("curl", *args), folder, SOCKET_PATH)


def hole_in(app: Path) -> Path:
    return app / "Contents" / "MacOS" / "hole"


def root(hole: Path, for_account: str | None = None) -> User:
    """Root. With `for_account`, as `sudo` from that account makes it: `SUDO_USER` names that one. Whether the app's own
    dialog, which elevates through osascript, leads Hole to the same account is unverified."""
    acting = ("env", f"SUDO_USER={for_account}") if for_account is not None else ()
    return User(hole, "root", ("sudo", "-n", *acting))


def current_user() -> str:
    import pwd  # POSIX only: the modules are collected on every platform

    return pwd.getpwuid(os.geteuid()).pw_name


def installing_person(hole: Path) -> User:
    """The user who installed the product: not root, in a process that started before the install made them a member of
    `hole`, as the app a person has open when they choose Install is."""
    return User(hole, f"{current_user()}, not root", ())


def is_member(user: str, group: str) -> bool:
    """Whether the account database counts `user` in `group` now (`dsmemberutil checkmembership`)."""
    r = subprocess.run(
        ["dsmemberutil", "checkmembership", "-U", user, "-G", group], capture_output=True, text=True, errors="replace"
    )
    answer = r.stdout.strip()
    if r.returncode != 0 or answer not in ("user is a member of the group", "user is not a member of the group"):
        pytest.fail(f"`dsmemberutil checkmembership -U {user} -G {group}` gave no answer: {describe(r)}", pytrace=False)
    return answer == "user is a member of the group"


@dataclass(frozen=True)
class UserTempFiles:
    """`app_requests.TempFiles` of `user`, in the folder macOS gives each account. By the system's own tools: another
    account may have no access to this process's Python."""

    user: User

    def _run(self, script: str, *args: str) -> str:
        ran = self.user.command("sh", "-c", script, "sh", *args)
        if ran.returncode != 0:
            pytest.fail(self.user.report(f"`{script}` with {args} failed", ran), pytrace=False)
        return ran.stdout

    def make(self, content: str) -> Path:
        return Path(
            self._run(
                'folder=$(getconf DARWIN_USER_TEMP_DIR) && file=$(mktemp "${folder%/}/hole.XXXXXX") && '
                'printf %s "$1" >"$file" && printf %s "$file"',
                content,
            )
        )

    def read(self, file: Path) -> str:
        return self._run('cat "$1"', str(file))

    def delete(self, *files: Path) -> None:
        self._run('rm -f "$@"', *map(str, files))


# The service ==========================================================================================================


@dataclass(frozen=True)
class Bridge:
    """The installed bridge."""

    root: User
    person: User
    # A folder every account can read and write.
    folder: Path

    def _started(self, job: str, runs_before: int | None) -> bool:
        """Whether `job`, a reading of launchd's, shows the awaited bridge started. Fails the case if that one has ended.

        With `runs_before`, launchd's start count before a restart, the awaited bridge is the next start, and a second
        one means that it ended. Without it, a job that has ended at all fails.
        """
        if runs_before is None:
            if (exit_code := job_exit(job)) is not None:
                pytest.fail(failure(f"the installed bridge exited ({exit_code})"), pytrace=False)
            return True
        starts = _job_number(job, "runs") - runs_before
        if starts > 1:
            pytest.fail(
                failure(
                    f"launchd started the bridge {starts} times after the restart: the restarted bridge ended "
                    f"({job_exit(job)})"
                ),
                pytrace=False,
            )
        return starts == 1

    def _wait_until_answering(self, runs_before: int | None) -> None:
        """Re-send a Status until the bridge answers it.

        `runs_before` is that of `_started`.
        """
        last_report, refusal = None, "none sent"
        while True:
            job = read_job()
            started = self._started(job, runs_before)
            if started:
                status = self.root.app(self.folder).send("Status")
                if status.returncode == 0:
                    # Read after the answer, which a bridge started in place of the awaited one could have given.
                    self._started(read_job(), runs_before)
                    return
                # Without the time each log line begins with, so that the same refusal is printed once.
                said = re.sub(r"^\d{4}-\d\d-\d\dT\S+\s+", "", status.stderr, flags=re.MULTILINE).strip()
                refusal = f"exit {status.returncode}: {said}"
            # A step timeout kills this process before teardown, so print evidence as it changes.
            report = f"=== bridge not ready; launchd state: {job_state(job)}; started since: {started}; last Status: {refusal}"
            if report != last_report:
                emit(report)
                last_report = report
            # Readiness is a Status round trip no event announces (`bridge run --service`, the launchd job, rejects
            # `--ready-notify`); re-poll until it answers. The CI step timeout bounds a bridge that never does.
            time.sleep(0.5)

    def install(self) -> None:
        """Run the install of the app in /Applications and wait for its bridge to answer."""
        # The arguments of the app's own install (`setup::elevated_bridge_args`).
        installed = self.root.run("bridge", "install", "--log-dir", str(self.folder / "install-log"))
        if installed.returncode != 0:
            log = sudo("sh", "-c", 'cat "$1"/*', "sh", str(self.folder / "install-log"))
            pytest.fail(
                f"{self.root.report('hole bridge install failed', installed)}\n=== its own log ===\n"
                f"{log.stdout}{log.stderr}",
                pytrace=False,
            )
        self._wait_until_answering(None)
        if (program := job_program(read_job())) != str(HELPER_PATH):
            pytest.fail(failure(f"the bridge runs {program!r}, not the installed copy {HELPER_PATH}"), pytrace=False)

    def restart(self) -> None:
        """Have launchd stop the bridge and start it again; return once the new one answers."""
        runs_before = _job_number(read_job(), "runs")
        restarted = sudo("launchctl", "kickstart", "-k", f"system/{LAUNCHD_LABEL}")
        if restarted.returncode != 0:
            pytest.fail(failure("launchctl kickstart -k failed", restarted), pytrace=False)
        self._wait_until_answering(runs_before)

    def kill(self) -> None:
        """Kill the bridge's process (SIGKILL); return once the one launchd starts in its place answers."""
        job = read_job()
        runs_before, pid = _job_number(job, "runs"), _job_number(job, "pid")
        killed = sudo("kill", "-9", str(pid))
        if killed.returncode != 0:
            pytest.fail(failure(f"kill -9 of the bridge (pid {pid}) failed", killed), pytrace=False)
        self._wait_until_answering(runs_before)

    def end_and_ask(self) -> None:
        """Have the bridge end as asked (SIGTERM). launchd must leave it so until the person's next request, which this
        sends; return once the bridge it starts has answered."""
        runs_before = _job_number(read_job(), "runs")
        ended = sudo("launchctl", "kill", "SIGTERM", f"system/{LAUNCHD_LABEL}")
        if ended.returncode != 0:
            pytest.fail(failure("launchctl kill SIGTERM failed", ended), pytrace=False)
        # No event tells that launchd has collected the process; the CI step timeout bounds one that never ends.
        while re.search(r"^\s*pid = ", job := read_job(), re.MULTILINE) is not None:
            time.sleep(0.5)
        found = (job_state(job), job_exit(job), _job_number(job, "runs"))
        if found != ("not running", "exit code 0", runs_before):
            pytest.fail(failure(f"launchd did not leave the ended bridge alone: {found}"), pytrace=False)
        asked = self.person.app(self.folder).send("Status")
        if asked.returncode != 0:
            pytest.fail(self.person.report("the request that is to start the bridge failed", asked), pytrace=False)
        self._wait_until_answering(runs_before)


@contextmanager
def install_bridge(app: Path, folder: Path, installer: User | None = None) -> Iterator[Bridge]:
    """Install `app`'s bridge as root, or as `installer`, wait until it answers, and uninstall it at the end."""
    leftovers = [p for p in (HELPER_PATH, PLIST_PATH, SOCKET_PATH) if p.exists()]
    if leftovers:
        pytest.fail(f"refusing to install over an existing Hole bridge: {leftovers}", pytrace=False)
    preexisting = Preexisting.snapshot()
    hide_server_address()
    hole = hole_in(app)
    bridge = Bridge(installer or root(hole), installing_person(hole), folder)
    ok = False
    try:
        bridge.install()
        yield bridge
        ok = True
    finally:
        # Before the teardown removes it.
        print(f"=== the bridge's whole log of this install ===\n{bridge_log()}", flush=True)
        problems = tear_down(hole, preexisting)
        if problems:
            report_teardown_failure(failure("\n".join(problems)), primary_ok=ok)


def assert_the_person_is_admitted_by_the_group(person: User, folder: Path) -> None:
    """The person is who the cases are about: not root, and a member of `hole`. Prints what this process's groups hold,
    which says whether the membership reached a process older than it."""
    user = current_user()
    assert os.geteuid() != 0, "the test runs as root, so it cannot show what a person who is not root meets"
    assert is_member(user, GROUP), (
        f"{user} is not a member of `{GROUP}` after the install, which adds the installing user"
    )
    status = person.app(folder).send("Status")
    emit(
        "\n".join([
            f"=== {user}, not root, after the install made them a member of `{GROUP}` ===",
            record("id"),
            f"this process's groups: {os.getgroups()}",
            record("ls", "-l", str(SOCKET_PATH)),
            f"a Status from {user}: {describe(status)}",
        ])
    )


# Fixtures for the modules =============================================================================================


@pytest.fixture(scope="module")
def bridge(applications_app: Path, shared_folder: Path) -> Iterator[Bridge]:
    """The bridge installed from the app in /Applications, with no quarantine mark, for the module."""
    with install_bridge(applications_app, shared_folder) as b:
        yield b


@pytest.fixture(scope="module")
def person(bridge: Bridge, shared_folder: Path) -> User:
    assert_the_person_is_admitted_by_the_group(bridge.person, shared_folder)
    return bridge.person
