"""Who sends the app's requests on Windows (`app_requests.AppClient`)."""

from dataclasses import dataclass
from pathlib import Path

import pytest
from app_requests import AppClient
from connect_journey import REPO_ROOT
from member import UnelevatedMember
from support import BRIDGE_LOG, BRIDGE_SOCKET, InstalledCli, run_bounded, take_log_baseline
from windows_machine import CURL, WindowsMachine

TEMP_FILE = REPO_ROOT / "tests" / "installed" / "temp_file.py"


@dataclass(frozen=True)
class PersonTempFiles:
    """`app_requests.TempFiles` of the person, who is not elevated."""

    person: UnelevatedMember

    def _run(self, *step: str) -> str:
        ran = WindowsMachine(self.person).run_python(TEMP_FILE, *step)
        if ran.returncode != 0:
            pytest.fail(self.person.report(f"`{TEMP_FILE.name}` with {step} failed", ran), pytrace=False)
        return ran.stdout

    def make(self, content: str) -> Path:
        return Path(self._run("make", content))

    def read(self, file: Path) -> str:
        return self._run("read", str(file))

    def delete(self, *files: Path) -> None:
        self._run("delete", *map(str, files))


def as_the_person(person: UnelevatedMember) -> AppClient:
    return AppClient(person, WindowsMachine(person).run_curl, person.scratch, BRIDGE_SOCKET)


def as_an_administrator(scratch: Path) -> AppClient:
    """This elevated process: what the app's elevated helper runs as."""
    return AppClient(
        InstalledCli(take_log_baseline(BRIDGE_LOG)),
        lambda *args: run_bounded([str(CURL), *args], "`curl` to the bridge"),
        scratch,
        BRIDGE_SOCKET,
    )
