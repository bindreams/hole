"""The requests the app sends to the installed bridge, and what the bridge answers.

`hole bridge ipc-send --request-file` sends a request with the app's own client. It prints no answer, so what the bridge
says is read with `curl`. For an account the bridge does not admit, the app runs the same command elevated: that helper
takes the request from the account's temp folder, and leaves its report there (`--result-file`). Each platform's lane
makes its own `AppClient`s.
"""

import json
import subprocess
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Protocol

import pytest
from connect_journey import InstalledHole

# The bridge refuses this server wherever it is named: Hole does not ship its plugin.
REFUSED_SERVER = {
    "id": "x",
    "name": "x",
    "server": "192.0.2.1",
    "server_port": 1,
    "method": "aes-256-gcm",
    "password": "x",
    "plugin": "not-bundled",
}


class Helper(Enum):
    """What the app runs elevated to have a request sent: a `hole bridge` command, and its option for the request."""

    SEND = ("ipc-send", "--request-file")
    GRANT_AND_SEND = ("grant-access", "--then-send-file")


class TempFiles(Protocol):
    """Files in a person's own temp folder. Each step is made as that person, and fails the case when they cannot."""

    def make(self, content: str) -> Path: ...

    def read(self, file: Path) -> str: ...

    def delete(self, *files: Path) -> None:
        """One that is not there is no error."""
        ...


@dataclass(frozen=True)
class HandedOver:
    """What became of a request that the app left for a helper."""

    command: subprocess.CompletedProcess[str]
    # A `Report` of `crates/hole/src/elevation/report.rs`, `None` when the helper wrote nothing.
    report: dict | None


@dataclass(frozen=True)
class AppClient:
    """The app's requests, as whoever `hole` and `curl` run as. A request is a `BridgeRequest` as JSON, a change a
    `SettingsChange`."""

    hole: InstalledHole
    curl: Callable[..., subprocess.CompletedProcess[str]]
    # A folder that both `hole` and this process can write.
    scratch: Path
    # The bridge's.
    socket: Path

    def send(self, request: dict | str) -> subprocess.CompletedProcess[str]:
        """Send `request`. The command exits 0 when the bridge did as asked."""
        # A new name each time: `ipc-send` sends nothing for one it has sent a request from before.
        request_file = self.scratch / f"request-{uuid.uuid4().hex}.json"
        request_file.write_text(json.dumps(request), encoding="utf-8")
        # `hole` may run as another account than this process.
        request_file.chmod(0o666)
        return self.hole.run("bridge", "ipc-send", "--request-file", str(request_file))

    def hand_over(self, request: dict, person: TempFiles, helper: Helper = Helper.SEND) -> HandedOver:
        """Run `helper` as this client, with the request and the report in the temp folder of `person`. Only a start, a
        stop and a change of the settings have a report."""
        # The app makes both: the helper finds the report's file empty.
        request_file, report_file = person.make(json.dumps(request)), person.make("")
        command = self.hole.run("bridge", *helper.value, str(request_file), "--result-file", str(report_file))
        report = person.read(report_file)
        # The helper's claim of the request stays beside it.
        person.delete(request_file, Path(f"{request_file}.claim"), report_file)
        return HandedOver(command, json.loads(report) if report else None)

    def do(self, request: dict | str) -> subprocess.CompletedProcess[str]:
        """`send`, failing the case unless the bridge did as asked."""
        sent = self.send(request)
        if sent.returncode != 0:
            what = request if isinstance(request, str) else next(iter(request))
            pytest.fail(self.hole.report(f"{what} did not succeed", sent), pytrace=False)
        return sent

    def change(self, *changes: dict) -> None:
        for change in changes:
            self.do({"ChangeSettings": change})

    def connect(self) -> subprocess.CompletedProcess[str]:
        """What the Connect button asks for. Fails the case unless the bridge is then connected."""
        connected = self.do({"Start": {"source": "settings", "attempt_id": str(uuid.uuid4())}})
        # `ipc-send` exits 0 for a start that was cancelled too.
        assert self.connection() == "connected", self.hole.report("the bridge is not connected", connected)
        return connected

    def disconnect(self) -> subprocess.CompletedProcess[str]:
        """What the Disconnect button asks for."""
        return self.do({"Stop": {"supersedes": []}})

    def _read(self, path: str) -> dict:
        url = f"http://localhost{path}"
        answer = self.curl("-sS", "--fail", "-X", "GET", "--unix-socket", str(self.socket), url)
        if answer.returncode != 0:
            pytest.fail(self.hole.report(f"the bridge did not answer GET {path}", answer), pytrace=False)
        return json.loads(answer.stdout)

    def settings(self) -> dict:
        """The system-wide settings, as the bridge shows them. Fails the case when it has none to show."""
        view = self._read("/v1/settings")
        assert view["state"] == "read", f"the bridge shows no settings: {view}"
        return view["settings"]

    def status(self) -> dict:
        return self._read("/v1/status")

    def connection(self) -> str:
        return self.status()["state"]

    def lockdown_on(self) -> subprocess.CompletedProcess[str]:
        """What ticking Lockdown asks for."""
        return self.do({"LockdownOn": {"attempt_id": str(uuid.uuid4())}})

    def unblock(self) -> subprocess.CompletedProcess[str]:
        """What Unblock Network asks for."""
        return self.do({"Unblock": {"supersedes": []}})

    def connection_after_the_service_start(self) -> str:
        """The state of the connection once the service, which has just started, has connected by itself or decided not
        to.

        Status does not wait for that: until the bridge has decided, it answers `stopped`. A start waits its turn behind
        the decision and the connect. This one then finds the connection, or is refused for its plugin before it changes
        the target, a block or the network (`ProxyManager::start_begun`).
        """
        config = {"server": REFUSED_SERVER, "local_port": 1}
        start = {"Start": {"source": {"explicit": config}, "attempt_id": str(uuid.uuid4())}}
        waited = self.send(start)
        if waited.returncode != 0 and "is not bundled with Hole" not in waited.stderr:
            what = "the bridge did not take a start after the service's own"
            pytest.fail(self.hole.report(what, waited), pytrace=False)
        return self.connection()
