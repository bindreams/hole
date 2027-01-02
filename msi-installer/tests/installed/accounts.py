"""A second account of the machine, made for a test and deleted after it."""

import os
import secrets
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from connect_journey import report_teardown_failure
from support import loaded_user_hives, run_bounded

# The names under which PowerShell is handed the account and the program.
_START_NAME, _START_PASSWORD, _START_EXE = "HOLE_TEST_ACCOUNT", "HOLE_TEST_PASSWORD", "HOLE_TEST_EXE"


@dataclass(frozen=True)
class Account:
    """A local standard account, signed in as far as its profile and its registry go."""

    name: str
    sid: str
    password: str = field(repr=False)
    profile: Path

    @property
    def app_data(self) -> Path:
        """The account's roaming application data."""
        return self.profile / "AppData" / "Roaming"

    def write_file(self, path: Path, content: bytes) -> None:
        """Write `path`, and make the folder it is in, as this account: it owns both."""
        import win32security  # Windows only

        token = _logon(self.name, self.password)
        try:
            win32security.ImpersonateLoggedOnUser(token)
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
            finally:
                win32security.RevertToSelf()
        finally:
            token.Close()

    def start(self, exe: Path) -> int:
        """Start `exe` as this account, on this desktop; return its process id."""
        script = (
            "$ErrorActionPreference = 'Stop'; "
            f"$password = ConvertTo-SecureString $env:{_START_PASSWORD} -AsPlainText -Force; "
            f"$account = [pscredential]::new($env:{_START_NAME}, $password); "
            f"$exe = $env:{_START_EXE}; "
            "$process = Start-Process $exe -Credential $account -LoadUserProfile -UseNewEnvironment "
            "-PassThru -WorkingDirectory (Split-Path $exe); "
            "$process.Id"
        )
        started = run_bounded(
            ["pwsh", "-NoProfile", "-NonInteractive", "-Command", script],
            f"starting {exe.name} as {self.name}",
            check=True,
            env={**os.environ, _START_NAME: self.name, _START_PASSWORD: self.password, _START_EXE: str(exe)},
        )
        return int(started.stdout)


def _end_processes(name: str) -> None:
    """End every process of the account `name`. The last may still be going down when this returns."""
    # `Kill` and `WaitForExit` of a process that is already gone are no error: each object holds its process's handle
    # from `HasExited` on. `Kill` of one that is going down by itself is an access-denied error, and the wait sees its end.
    script = (
        "$ErrorActionPreference = 'Stop'; "
        f"$owner = [Environment]::MachineName + '\\' + $env:{_START_NAME}; "
        "while ($running = @(Get-Process -IncludeUserName | Where-Object UserName -eq $owner)) { "
        "foreach ($process in $running) { "
        "try { if (-not $process.HasExited) { $process.Kill() } } catch { Write-Output $_.ToString() }; "
        "$process.WaitForExit() } }"
    )
    run_bounded(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", script],
        f"ending the processes of {name}",
        check=True,
        env={**os.environ, _START_NAME: name},
    )


def _logon(name: str, password: str):
    import win32security  # Windows only

    return win32security.LogonUser(
        name, ".", password, win32security.LOGON32_LOGON_INTERACTIVE, win32security.LOGON32_PROVIDER_DEFAULT
    )


@contextmanager
def another_signed_in_account() -> Iterator[Account]:
    """Yield a new account whose hive is loaded under `HKEY_USERS`, as a signed-in person's is. Afterwards its processes
    are ended, and it and its profile deleted; a profile that stays fails the case."""
    import pywintypes  # Windows only
    import win32net
    import win32netcon
    import win32profile
    import win32security

    name = f"holetest{secrets.token_hex(3)}"
    password = secrets.token_urlsafe(24) + "aA1!"
    win32net.NetUserAdd(
        None,
        1,
        {"name": name, "password": password, "priv": win32netcon.USER_PRIV_USER, "flags": win32netcon.UF_SCRIPT},
    )
    sid = None
    released = ok = False
    kept = None
    try:
        sid = win32security.ConvertSidToStringSid(win32security.LookupAccountName(None, name)[0])
        token = _logon(name, password)
        try:
            profile = win32profile.LoadUserProfile(token, {"UserName": name, "Flags": win32profile.PI_NOUI})
            try:
                yield Account(name, sid, password, Path(win32profile.GetUserProfileDirectory(token)))
                ok = True
            finally:
                try:
                    _end_processes(name)
                finally:
                    win32profile.UnloadUserProfile(token, profile)
                released = True
        finally:
            token.Close()
    finally:
        if sid is not None:
            # Windows unloads the hive once the last process of the account is gone, and deletes no profile before. A
            # cleanup that failed above leaves it loaded.
            while released and sid in loaded_user_hives():
                time.sleep(0.2)
            try:
                win32profile.DeleteProfile(sid)
            except pywintypes.error as e:
                kept = f"the profile of {name} ({sid}) could not be deleted: {e}"
        win32net.NetUserDel(None, name)
        if kept is not None:
            report_teardown_failure(kept, primary_ok=ok and released)
