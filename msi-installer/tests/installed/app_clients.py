"""Who sends the app's requests on Windows (`app_requests.AppClient`)."""

from pathlib import Path

from app_requests import AppClient
from member import UnelevatedMember
from support import BRIDGE_LOG, BRIDGE_SOCKET, InstalledCli, run_bounded, take_log_baseline
from windows_machine import CURL, WindowsMachine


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
