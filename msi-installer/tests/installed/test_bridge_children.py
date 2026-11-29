"""A person's waits on the installed bridge run no PowerShell and no `pnputil`.

The waits: a service start (every install, boot and update), until the bridge answers its first request; and a
Disconnect (`hole proxy stop` as the installing user, not elevated, as the dashboard sends it) of a full-tunnel and of a
socks-only proxy, until the bridge answers. Each of those programs costs the person seconds of a cold start, and the
snapshots that once ran them made a Disconnect take 7 to 17 seconds and left the bridge unanswering for up to 20
seconds after each start (bindreams/hole#1387).

The bridge has no reason to start either program at any time, so the test reads once every process the installed
`hole.exe` created from the service start until the last stop is answered. A child started after that would escape the
read, but none exists: Hole's shipped code starts neither program anywhere. The processes are read from Windows'
Security log: the module turns on process-creation auditing (event 4688) and puts the machine's audit policy back
afterwards. The creator is matched by its image path, which a reused pid cannot fake. The run ends with a process of the
test's own under a name unique to the run, and the read waits until the log holds it, then checks every record it got,
the ones after the end process included. It misses a process created before the end process only if the log records
that process after the read that found the end process. Windows documents no order for these records: this is assumed,
unmeasured. Any route command in the run shows that the read sees the bridge's children at all.

The far side is the `ss_plugin_server` example with no plugin, as in `test_full_tunnel.py`: it needs the example built
(`cargo build -p plugin-e2e --example ss_plugin_server`). No page is fetched.
"""

import json
import os
import shutil
import subprocess
import tempfile
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

import pytest
from connect_journey import SOCKS_PORT, fail_unless_started, report_teardown_failure, run_far_side, server_entry
from member import UnelevatedMember, assert_only_the_bridges_grant_admits
from member import member  # noqa: F401 (fixture)
from support import BIN_DIR, SERVICE, restart_service
from support import gsudo_environment, installed_hole, msi_path  # noqa: F401 (fixtures)
from windows_machine import WindowsMachine

pytestmark = pytest.mark.system_wide

# This module's install and uninstall logs (`installed_hole`).
MSIEXEC_LOG_STEM = "msi-bridge-children"

# Both the bridge and the `hole` CLI: neither starts the programs below.
HOLE_EXE = BIN_DIR / "hole.exe"
# Image names, compared case-insensitively, that the bridge may never start.
FORBIDDEN = ("powershell.exe", "pnputil.exe")
# What the bridge runs to change routes on Windows: the read must hold one from anywhere in the run.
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
    pid: int | None
    # The creator's image path, `None` where the record has none: `Path` compares it case-insensitively on Windows.
    creator: Path | None
    creator_pid: int | None
    # Empty where the record has none.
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
        record = $e.RecordId; pid = $data.NewProcessId; creator = $data.ParentProcessName
        creator_pid = $data.ProcessId; image = $data.NewProcessName
    }
}
ConvertTo-Json -InputObject @($rows) -Compress
"""

# `HOLE_OLDEST` is `1` for the oldest record, empty for the newest.
_EDGE_RECORD = """
$ErrorActionPreference = 'Stop'
try {
    (Get-WinEvent -LogName Security -MaxEvents 1 -Oldest:($env:HOLE_OLDEST -eq '1')).RecordId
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
    """The newest record's id, 0 when the log is empty."""
    return int(_pwsh(_EDGE_RECORD, {"HOLE_OLDEST": ""}).strip())


def oldest_record() -> int:
    """The oldest record's id, 0 when the log is empty."""
    return int(_pwsh(_EDGE_RECORD, {"HOLE_OLDEST": "1"}).strip())


def _process_id(value: str | None) -> int | None:
    # Hexadecimal (`0x1a2c`).
    return None if value is None else int(value, 16)


def created_after(record: int) -> list[Created]:
    rows = json.loads(_pwsh(_READ_CREATED, {"HOLE_AFTER": str(record)}) or "[]")
    return [
        Created(
            record=int(r["record"]),
            pid=_process_id(r["pid"]),
            creator=Path(r["creator"]) if r["creator"] else None,
            creator_pid=_process_id(r["creator_pid"]),
            image=r["image"] or "",
        )
        for r in rows
    ]


def created_until_now(after: int) -> list[Created]:
    """Every process recorded since record `after`, once the log holds a process this test starts now; oldest first.

    That process is a copy of `cmd.exe` under a name unique to this call, so no other record carries its name. Fails
    when the log has not recorded it within `AUDIT_RECORD_SECONDS`, or has overwritten a record after `after`.
    """
    # A scanner may still hold the copy after it exits; a leftover in the temporary folder is harmless.
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        end = Path(folder) / f"hole-bridge-children-end-{uuid.uuid4().hex}.exe"
        shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe", end)
        subprocess.run([str(end), "/d", "/c", "exit 0"], check=True)
    deadline = time.monotonic() + AUDIT_RECORD_SECONDS
    while True:
        created = created_after(after)
        if any(c.name == end.name.casefold() for c in created):
            # Read after the records: the oldest id only grows, so this also held when they were read.
            oldest = oldest_record()
            assert oldest <= after + 1, (
                f"the Security log overwrote records after {after} (its oldest is now {oldest}), "
                "so the read may have missed processes: enlarge the log"
            )
            return sorted(created, key=lambda c: c.record)
        assert time.monotonic() < deadline, (
            f"the Security log did not record this test's own process ({end.name}) within {AUDIT_RECORD_SECONDS}s: "
            "process-creation auditing is not on"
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


# The waits ============================================================================================================


def answer_after_a_service_start(member: UnelevatedMember) -> None:
    restart_service()
    member.phase = f"after a restart of the {SERVICE} service"
    # A stop with no proxy running is answered and changes nothing: the bridge's first answer after its start.
    answered = member.run("proxy", "stop")
    assert answered.returncode == 0, member.report("the restarted bridge did not answer", answered)


def disconnect(member: UnelevatedMember, tunnel_mode: str) -> None:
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
            stopped = member.run("proxy", "stop")
            assert stopped.returncode == 0, member.report("hole proxy stop failed", stopped)
            stopped_ok = True
        finally:
            if not stopped_ok:
                # So no wait leaves a proxy for the next one to find.
                again = member.run("proxy", "stop")
                if again.returncode != 0:
                    report_teardown_failure(member.report("hole proxy stop failed", again), primary_ok=False)


# The case =============================================================================================================


def test_the_bridge_starts_no_powershell_or_pnputil_from_its_start_to_its_last_stop(member: UnelevatedMember):
    assert_only_the_bridges_grant_admits(member.recorded("version"))
    after = newest_record()
    failures: list[BaseException] = []
    try:
        answer_after_a_service_start(member)
        for tunnel_mode in ("full", "socks-only"):
            disconnect(member, tunnel_mode)
    except (Exception, pytest.fail.Exception) as step:
        failures.append(step)
    # Read even when a step failed: what ran until then is still the answer.
    try:
        started = [c for c in created_until_now(after) if c.creator == HOLE_EXE]
    except (Exception, pytest.fail.Exception) as read:
        _raise_in_order([*failures, read])
    lines = [f"  {c.image} (pid {c.pid}, created by pid {c.creator_pid})" for c in started] or ["  (none)"]
    print("\n".join([f"=== processes {HOLE_EXE} (bridge or CLI) started ===", *lines]), flush=True)
    # Only a run whose steps all passed ran a route command for sure. Today route commands are the bridge's only
    # children in this run. bindreams/hole#1430 replaces them with API calls; this then needs another child the bridge
    # is known to start.
    if not failures and not any(c.name in ROUTE_COMMANDS for c in started):
        failures.append(
            AssertionError("the read saw no route command anywhere in the run, so it would not see a PowerShell either")
        )
    forbidden = [f"{c.image} (created by pid {c.creator_pid})" for c in started if c.name in FORBIDDEN]
    if forbidden:
        failures.append(
            AssertionError(f"hole.exe (bridge or CLI) started {', '.join(forbidden)}: the person waited on it")
        )
    if failures:
        _raise_in_order(failures)


def _raise_in_order(failures: list[BaseException]) -> NoReturn:
    """Raises the one failure, or every failure as a group in the order they happened."""
    if len(failures) == 1:
        raise failures[0]
    raise BaseExceptionGroup("the case failed more than once, in this order", failures)
