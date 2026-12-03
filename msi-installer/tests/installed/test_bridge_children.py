"""A person's waits on the installed bridge run no PowerShell, no `pnputil` and no WFP dump of `netsh`.

The waits: a service start (every install, boot and update), until the bridge answers its first request; and a
Disconnect (`hole proxy stop` as the installing user, not elevated, as the dashboard sends it) of a full-tunnel and of a
socks-only proxy, until the bridge answers. Each of those programs costs the person seconds of a cold start.

The bridge has no reason to start any of them, so the test reads once, from the Security log (event 4688), every process
the installed `hole.exe` created from the service start on. The read ends once the log holds a process of the test's
own. It misses a child started after the last answer (Hole's shipped code starts none of them anywhere), or one the log
records after the read that found the end process: Windows documents no record order, so that order is assumed,
unmeasured.

The far side is the `ss_plugin_server` example with no plugin, as in `test_full_tunnel.py`: it needs the example built
(`cargo build -p plugin-e2e --example ss_plugin_server`). No page is fetched.
"""

import json
import os
import shutil
import tempfile
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

import audit_policy
import pytest
from connect_journey import SOCKS_PORT, fail_unless_started, report_teardown_failure, run_far_side, server_entry
from member import UnelevatedMember, assert_only_the_bridges_grant_admits
from member import member  # noqa: F401 (fixture)
from support import BIN_DIR, SERVICE, restart_service, run_bounded
from support import gsudo_environment, installed_hole, msi_path  # noqa: F401 (fixtures)
from windows_machine import WindowsMachine

pytestmark = pytest.mark.system_wide

# This module's install and uninstall logs (`installed_hole`).
MSIEXEC_LOG_STEM = "msi-bridge-children"

# Both the bridge and the `hole` CLI: neither starts the programs below.
HOLE_EXE = BIN_DIR / "hole.exe"
# Image names, compared case-insensitively, that the bridge may never start.
FORBIDDEN = ("powershell.exe", "pwsh.exe", "pnputil.exe")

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
    command_line: str

    @property
    def name(self) -> str:
        return Path(self.image).name.casefold()

    @property
    def _words(self) -> list[str]:
        # A program path with a space splits into words, none of them a word checked below.
        return self.command_line.casefold().split()

    @property
    def is_forbidden(self) -> bool:
        return self.name in FORBIDDEN or (self.name == "netsh.exe" and "wfp" in self._words)

    @property
    def is_route_command(self) -> bool:
        """A `route` or `netsh ... route` command, told by its command line, so a record without one is never it."""
        match self.name:
            case "route.exe":
                return len(self._words) > 1
            case "netsh.exe":
                return "route" in self._words and "wfp" not in self._words
            case _:
                return False


@dataclass(frozen=True)
class SecurityLogRead:
    created: list[Created]
    # Records saying the log lost audit records: 4612 (the audit queue overflowed) and 1101 (the transport dropped them).
    dropped: list[int]


_READ_AFTER = """
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$ErrorActionPreference = 'Stop'
try {
    $events = @(Get-WinEvent -LogName Security `
        -FilterXPath "*[System[(EventID=4688 or EventID=4612 or EventID=1101) and EventRecordID>$env:HOLE_AFTER]]")
} catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
    $events = @()
}
$auditing = 'Microsoft-Windows-Security-Auditing'
$created = foreach ($e in @($events | Where-Object { $_.Id -eq 4688 -and $_.ProviderName -eq $auditing })) {
    $data = @{}
    foreach ($d in ([xml]$e.ToXml()).Event.EventData.Data) { if ($d.Name) { $data[$d.Name] = $d.'#text' } }
    [pscustomobject]@{
        record = $e.RecordId; pid = $data.NewProcessId; creator = $data.ParentProcessName
        creator_pid = $data.ProcessId; image = $data.NewProcessName; command_line = $data.CommandLine
    }
}
$dropped = foreach ($e in $events) {
    if (($e.Id -eq 4612 -and $e.ProviderName -eq $auditing) -or
        ($e.Id -eq 1101 -and $e.ProviderName -eq 'Microsoft-Windows-Eventlog')) { $e.RecordId }
}
ConvertTo-Json -InputObject @{ created = @($created); dropped = @($dropped) } -Compress -Depth 4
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


def _pwsh(script: str, phase: str, env: dict[str, str]) -> str:
    command = ["pwsh", "-NoProfile", "-NonInteractive", "-Command", script]
    return run_bounded(command, phase, check=True, env={**os.environ, **env}).stdout


def newest_record() -> int:
    """The newest record's id, 0 when the log is empty."""
    return int(_pwsh(_EDGE_RECORD, "reading the Security log's newest record", {"HOLE_OLDEST": ""}).strip())


def oldest_record() -> int:
    """The oldest record's id, 0 when the log is empty."""
    return int(_pwsh(_EDGE_RECORD, "reading the Security log's oldest record", {"HOLE_OLDEST": "1"}).strip())


def _process_id(value: str | None) -> int | None:
    # Hexadecimal (`0x1a2c`).
    return None if value is None else int(value, 16)


def read_after(record: int) -> SecurityLogRead:
    raw = json.loads(_pwsh(_READ_AFTER, "reading the Security log", {"HOLE_AFTER": str(record)}))
    created = [
        Created(
            record=int(r["record"]),
            pid=_process_id(r["pid"]),
            creator=Path(r["creator"]) if r["creator"] else None,
            creator_pid=_process_id(r["creator_pid"]),
            image=r["image"] or "",
            command_line=r["command_line"] or "",
        )
        for r in raw["created"]
    ]
    return SecurityLogRead(created, [int(d) for d in raw["dropped"]])


def created_until_now(after: int) -> list[Created]:
    """Every process recorded since record `after`, once the log holds a process this test starts now; oldest first.

    That process is a copy of `cmd.exe` under a name unique to this call, so no other record carries its name. Fails
    when the log has not recorded it within `AUDIT_RECORD_SECONDS`, has overwritten a record after `after`, or has
    recorded that it lost audit records.
    """
    # A scanner may still hold the copy after it exits; a leftover in the temporary folder is harmless.
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        end = Path(folder) / f"hole-bridge-children-end-{uuid.uuid4().hex}.exe"
        shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe", end)
        run_bounded([str(end), "/d", "/c", "exit 0"], "the test's own end process", check=True)
    deadline = time.monotonic() + AUDIT_RECORD_SECONDS
    while True:
        read = read_after(after)
        if any(c.name == end.name.casefold() for c in read.created):
            # Read after the records: the oldest id only grows, so this also held when they were read.
            oldest = oldest_record()
            assert oldest <= after + 1, (
                f"the Security log overwrote records after {after} (its oldest is now {oldest}), "
                "so the read may have missed processes: enlarge the log"
            )
            assert not read.dropped, (
                f"the Security log recorded that it lost audit records during the run (records {read.dropped}, "
                "events 4612 or 1101), so the read may have missed processes"
            )
            return sorted(read.created, key=lambda c: c.record)
        if time.monotonic() >= deadline:
            _fail_unrecorded(end.name, after, read)
        time.sleep(_AUDIT_REREAD_SECONDS)


def _fail_unrecorded(end: str, after: int, read: SecurityLogRead) -> NoReturn:
    oldest, newest = oldest_record(), newest_record()
    policy = audit_policy.auditpol(
        "/get", f"/subcategory:{audit_policy.PROCESS_CREATION}", phase="reading the process-creation audit policy"
    )
    raise AssertionError(
        f"the Security log did not record this test's own process ({end}) within {AUDIT_RECORD_SECONDS}s. "
        f"The last read found {len(read.created)} process records after record {after}, and records of lost audits "
        f"{read.dropped or 'none'}; the log now holds records {oldest} to {newest}. Either process-creation auditing "
        f"is off, or the log is full and does not overwrite. `auditpol /get` says:\n{policy}"
    )


@pytest.fixture(scope="module", autouse=True)
def process_auditing(installed_hole: Path) -> Iterator[None]:
    """Process creations are recorded with their command lines while the module runs; the settings are put back after."""
    audit_policy.save()
    try:
        audit_policy.enable()
        yield
    finally:
        audit_policy.restore()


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


def test_the_bridge_starts_no_powershell_pnputil_or_wfp_dump_from_its_start_to_its_last_stop(member: UnelevatedMember):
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
        # By image path, which a reused pid cannot fake.
        started = [c for c in created_until_now(after) if c.creator == HOLE_EXE]
    except (Exception, pytest.fail.Exception) as read:
        _raise_in_order([*failures, read])
    lines = [f"  {c.image}: {c.command_line} (pid {c.pid}, created by pid {c.creator_pid})" for c in started]
    print("\n".join([f"=== processes {HOLE_EXE} (bridge or CLI) started ===", *(lines or ["  (none)"])]), flush=True)
    # Positive control: route commands are the bridge's only children here. Skipped after a failed step, which may
    # have run none.
    if not failures and not any(c.is_route_command for c in started):
        failures.append(
            AssertionError(
                "the read saw no route command line anywhere in the run, so it would not see a forbidden child either"
            )
        )
    forbidden = [f"{c.image}: {c.command_line} (created by pid {c.creator_pid})" for c in started if c.is_forbidden]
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
