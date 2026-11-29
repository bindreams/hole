"""A person's wait on the installed bridge runs no PowerShell and no `pnputil`.

Two waits: a Disconnect (`hole proxy stop` as the installing user, not elevated, as the dashboard sends it), from the
request until the bridge answers; and a service start (every install, boot and update), from the start until the
bridge answers its first request. Each of those programs costs the person seconds of a cold start, and the snapshots
that once ran them made a Disconnect take 7 to 17 seconds and left the bridge unanswering for up to 20 seconds after
each start (bindreams/hole#1387).

The processes are read from Windows' Security log: the module turns on process-creation auditing (event 4688) and puts
the machine's audit policy back afterwards. A window ends with a process of the test's own, started once the bridge
has answered: the read waits until the log holds it, so every process the bridge started before that is in the log
too. The full-tunnel stop shows that the read sees the bridge's children at all: its route deletes are among them.

The far side is the `ss_plugin_server` example with no plugin, as in `test_full_tunnel.py`: it needs the example built
(`cargo build -p plugin-e2e --example ss_plugin_server`). No page is fetched.
"""

import json
import os
import re
import subprocess
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from connect_journey import SOCKS_PORT, fail_unless_started, report_teardown_failure, run_far_side, server_entry
from member import UnelevatedMember, assert_only_the_bridges_grant_admits
from member import member  # noqa: F401 (fixture)
from support import SERVICE, restart_service
from support import gsudo_environment, installed_hole, msi_path  # noqa: F401 (fixtures)
from windows_machine import WindowsMachine

pytestmark = pytest.mark.system_wide

# This module's install and uninstall logs (`installed_hole`).
MSIEXEC_LOG_STEM = "msi-bridge-children"

# Image names, compared case-insensitively, that no wait may contain.
FORBIDDEN = ("powershell.exe", "pnputil.exe")
# What the bridge runs to delete a split route on Windows.
ROUTE_COMMANDS = ("netsh.exe", "route.exe")

# `auditpol`'s "Process Creation" subcategory, by GUID: its name is localized.
PROCESS_CREATION = "{0CCE922B-69AE-11D9-BED3-505054503030}"

# Failure bound on the Security log recording the test's own process: auditing that does not take never records it.
AUDIT_RECORD_SECONDS = 2 * 60
_AUDIT_REREAD_SECONDS = 0.5


# The Security log =====================================================================================================


@dataclass(frozen=True)
class Created:
    """One process-creation record."""

    record: int
    pid: int
    creator: int
    image: str

    @property
    def name(self) -> str:
        return Path(self.image).name.casefold()


_READ_CREATED = """
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$ErrorActionPreference = 'Stop'
try {
    $events = @(Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4688 and EventRecordID>$env:HOLE_AFTER]]")
} catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
    $events = @()
}
$rows = foreach ($e in $events) {
    $data = @{}
    foreach ($d in ([xml]$e.ToXml()).Event.EventData.Data) { if ($d.Name) { $data[$d.Name] = $d.'#text' } }
    [pscustomobject]@{
        record = $e.RecordId; pid = $data.NewProcessId; creator = $data.ProcessId; image = $data.NewProcessName
    }
}
ConvertTo-Json -InputObject @($rows) -Compress
"""

_NEWEST_RECORD = """
$ErrorActionPreference = 'Stop'
try {
    (Get-WinEvent -LogName Security -MaxEvents 1).RecordId
} catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
    0
}
"""


def _pwsh(script: str, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=None if env is None else {**os.environ, **env},
    )
    assert result.returncode == 0, (
        f"reading the Security log failed (exit {result.returncode}):\n{result.stdout}\n{result.stderr}"
    )
    return result.stdout


def newest_record() -> int:
    return int(_pwsh(_NEWEST_RECORD).strip())


def created_after(record: int) -> list[Created]:
    rows = json.loads(_pwsh(_READ_CREATED, {"HOLE_AFTER": str(record)}) or "[]")
    # The two process ids are hexadecimal (`0x1a2c`).
    return [Created(int(r["record"]), int(r["pid"], 16), int(r["creator"], 16), r["image"]) for r in rows]


def created_until_now(after: int) -> list[Created]:
    """Every process created since record `after` and before a process this test starts now, oldest first.

    Fails when the log has not recorded that process within `AUDIT_RECORD_SECONDS`.
    """
    marker = subprocess.Popen(["cmd.exe", "/d", "/c", "exit 0"])
    marker.wait()
    deadline = time.monotonic() + AUDIT_RECORD_SECONDS
    while True:
        created = created_after(after)
        mark = next((c for c in created if c.pid == marker.pid and c.creator == os.getpid()), None)
        if mark is not None:
            return sorted((c for c in created if c.record < mark.record), key=lambda c: c.record)
        assert time.monotonic() < deadline, (
            f"the Security log did not record this test's own process (pid {marker.pid}) within "
            f"{AUDIT_RECORD_SECONDS}s: process-creation auditing is not on"
        )
        time.sleep(_AUDIT_REREAD_SECONDS)


@pytest.fixture(scope="module", autouse=True)
def process_auditing(installed_hole: Path) -> Iterator[None]:
    """Process-creation auditing is on while the module runs; the machine's audit policy is put back afterwards."""
    with tempfile.TemporaryDirectory() as folder:
        backup = Path(folder) / "audit-policy.csv"
        subprocess.run(["auditpol", "/backup", f"/file:{backup}"], check=True, capture_output=True)
        subprocess.run(
            ["auditpol", "/set", f"/subcategory:{PROCESS_CREATION}", "/success:enable"], check=True, capture_output=True
        )
        try:
            yield
        finally:
            subprocess.run(["auditpol", "/restore", f"/file:{backup}"], check=True, capture_output=True)


# The bridge ===========================================================================================================


def bridge_pid() -> int:
    result = subprocess.run(["sc.exe", "queryex", SERVICE], capture_output=True, text=True, errors="replace")
    match = re.search(r"PID\s*:\s*(\d+)", result.stdout)
    assert result.returncode == 0 and match is not None and int(match[1]) != 0, (
        f"`sc queryex {SERVICE}` names no running process (exit {result.returncode}):\n{result.stdout}"
    )
    return int(match[1])


def children(created: list[Created], pid: int) -> list[Created]:
    return [c for c in created if c.creator == pid]


def show(when: str, started: list[Created]) -> None:
    lines = [f"  {c.image} (pid {c.pid})" for c in started] or ["  (none)"]
    print("\n".join([f"=== processes the bridge started {when} ===", *lines]), flush=True)


def assert_none_forbidden(when: str, started: list[Created]) -> None:
    forbidden = [c.image for c in started if c.name in FORBIDDEN]
    assert not forbidden, f"the bridge started {', '.join(forbidden)} {when}: the person waited on it"


# The cases ============================================================================================================


def test_a_service_start_answers_before_any_snapshot(member: UnelevatedMember):
    assert_only_the_bridges_grant_admits(member.recorded("version"))
    after = newest_record()
    restart_service()
    pid = bridge_pid()
    member.phase = f"after a restart of the {SERVICE} service"
    # A stop with no proxy running is answered and changes nothing: the bridge's first answer after its start.
    answered = member.run("proxy", "stop")
    assert answered.returncode == 0, member.report("the restarted bridge did not answer", answered)
    when = "between its start and its first answer"
    started = children(created_until_now(after), pid)
    show(when, started)
    assert_none_forbidden(when, started)


@pytest.mark.parametrize("tunnel_mode", ["full", "socks-only"])
def test_a_disconnect_answers_before_any_snapshot(member: UnelevatedMember, tunnel_mode: str):
    assert_only_the_bridges_grant_admits(member.recorded("version"))
    machine = WindowsMachine(member)
    member.phase = f"in a {tunnel_mode} proxy"
    config = member.scratch / "server.json"
    with run_far_side("none", member.scratch, machine) as server:
        config.write_text(json.dumps(server_entry(server.description, None)), encoding="utf-8")
        stopped_ok = False
        try:
            started = member.run(
                "proxy",
                "start",
                "--config-file",
                str(config),
                "--tunnel-mode",
                tunnel_mode,
                "--local-port",
                str(SOCKS_PORT),
            )
            fail_unless_started(member, started, f"a {tunnel_mode} proxy")
            pid = bridge_pid()
            after = newest_record()
            stopped = member.run("proxy", "stop")
            assert stopped.returncode == 0, member.report("hole proxy stop failed", stopped)
            stopped_ok = True
        finally:
            if not stopped_ok:
                # So no case leaves a proxy for the next one to find.
                again = member.run("proxy", "stop")
                if again.returncode != 0:
                    report_teardown_failure(member.report("hole proxy stop failed", again), primary_ok=False)
    when = f"during the stop of a {tunnel_mode} proxy"
    started_during = children(created_until_now(after), pid)
    show(when, started_during)
    if tunnel_mode == "full":
        assert any(c.name in ROUTE_COMMANDS for c in started_during), (
            "the read saw none of the bridge's route deletes during the full-tunnel stop, so it would not see a "
            "PowerShell either"
        )
    assert_none_forbidden(when, started_during)
