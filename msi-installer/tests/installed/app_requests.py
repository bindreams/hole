"""The requests the app sends to the installed bridge, and what the bridge answers.

`hole bridge ipc-send --request-file` sends a request with the app's own client. It is also the helper that the app runs
elevated for an account the bridge does not admit, and `--result-file` is where that helper leaves its answer to the
app. It prints no answer, so what the bridge says is read with `curl`.
"""

import json
import subprocess
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import pytest
from connect_journey import InstalledHole
from member import UnelevatedMember
from support import BRIDGE_LOG, BRIDGE_SOCKET, InstalledCli, run_bounded, take_log_baseline
from windows_machine import CURL, WindowsMachine

SUCCESS = {"kind": "success"}


@dataclass(frozen=True)
class Sent:
    """What became of one request."""

    command: subprocess.CompletedProcess[str]
    # What the helper wrote for the app, `None` when it wrote nothing.
    outcome: dict | None


@dataclass(frozen=True)
class AppClient:
    """The app's requests, as whoever `hole` and `curl` run as. A request is a `BridgeRequest` as JSON, a change a
    `SettingsChange`."""

    hole: InstalledHole
    curl: Callable[..., subprocess.CompletedProcess[str]]
    # A folder that both `hole` and this process can write.
    scratch: Path

    def send(self, request: dict | str, helper: tuple[str, str] = ("ipc-send", "--request-file")) -> Sent:
        """Send `request`. `helper` is the `hole bridge` command and its option for the request."""
        name = uuid.uuid4().hex
        request_file, result_file = self.scratch / f"request-{name}.json", self.scratch / f"result-{name}.json"
        request_file.write_text(json.dumps(request), encoding="utf-8")
        # The app makes this file too: the helper finds it empty.
        result_file.touch()
        subcommand, option = helper
        command = self.hole.run("bridge", subcommand, option, str(request_file), "--result-file", str(result_file))
        outcome = result_file.read_text(encoding="utf-8")
        return Sent(command, json.loads(outcome) if outcome else None)

    def do(self, request: dict | str) -> subprocess.CompletedProcess[str]:
        """`send`, failing the case unless the bridge did as asked."""
        sent = self.send(request)
        if sent.command.returncode != 0 or sent.outcome != SUCCESS:
            what = request if isinstance(request, str) else next(iter(request))
            pytest.fail(self.hole.report(f"{what} did not succeed: {sent.outcome}", sent.command), pytrace=False)
        return sent.command

    def change(self, *changes: dict) -> None:
        for change in changes:
            self.do({"ChangeSettings": change})

    def connect(self) -> subprocess.CompletedProcess[str]:
        """What the Connect button asks for. Fails the case unless the bridge is then connected."""
        connected = self.do({"Start": {"source": "settings", "attempt_id": str(uuid.uuid4())}})
        # A start that was cancelled is a success to the helper.
        assert self.connection() == "connected", self.hole.report("the bridge is not connected", connected)
        return connected

    def _read(self, path: str) -> dict:
        url = f"http://localhost{path}"
        answer = self.curl("-sS", "--fail", "-X", "GET", "--unix-socket", str(BRIDGE_SOCKET), url)
        if answer.returncode != 0:
            pytest.fail(self.hole.report(f"the bridge did not answer GET {path}", answer), pytrace=False)
        return json.loads(answer.stdout)

    def settings(self) -> dict:
        """The system-wide settings, as the bridge shows them. Fails the case when it has none to show."""
        view = self._read("/v1/settings")
        assert view["state"] == "read", f"the bridge shows no settings: {view}"
        return view["settings"]

    def connection(self) -> str:
        """The state of the connection."""
        return self._read("/v1/status")["state"]

    def connection_after_the_service_start(self) -> str:
        """The state of the connection once the service, which has just started, has connected by itself or decided not
        to.

        For a time when Lockdown is off: turning it off changes nothing then, and waits its turn behind that decision
        and that connect.
        """
        self.do("LockdownOff")
        return self.connection()


def as_the_person(person: UnelevatedMember) -> AppClient:
    return AppClient(person, WindowsMachine(person).run_curl, person.scratch)


def as_an_administrator(scratch: Path) -> AppClient:
    """This elevated process: what the app's elevated helper runs as."""
    return AppClient(
        InstalledCli(take_log_baseline(BRIDGE_LOG)),
        lambda *args: run_bounded([str(CURL), *args], "`curl` to the bridge"),
        scratch,
    )
