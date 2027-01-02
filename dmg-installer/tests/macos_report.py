"""What the Mac held when a case failed, for its report: routes, DNS, pf, the service and the end of its log."""

import functools
import subprocess

from macos_machine import MacMachine
from redacted_output import hide

from dmg_installer.installed_bridge import LAUNCHD_LABEL, bridge_log, describe

HEADING = "=== what the Mac holds ==="
_LOG_LINES = 300


def record(*command: str) -> str:
    """What `command` printed and how it exited, for the log: its output is read by no check."""
    r = subprocess.run(command, capture_output=True, text=True, errors="replace")
    return f"$ {' '.join(command)}    (exit {r.returncode})\n{r.stdout}{r.stderr}"


@functools.cache
def hide_server_address() -> None:
    """Have the server's address replaced in what is printed. It is read once, before any case changes the machine
    (`macos_install.install_bridge`). Raises `MachineReadError`."""
    hide(MacMachine().default_interface_address())


def held() -> str:
    """Raises `MachineReadError` when the server's address, which this names, cannot be read to be replaced."""
    hide_server_address()
    return "\n".join([
        HEADING,
        record("netstat", "-rn"),
        record("scutil", "--dns"),
        record("sudo", "-n", "pfctl", "-s", "info"),
        record("sudo", "-n", "pfctl", "-s", "rules"),
        record("sudo", "-n", "pfctl", "-a", "*", "-s", "rules"),
        record("sudo", "-n", "launchctl", "print", f"system/{LAUNCHD_LABEL}"),
        record("sudo", "-n", "ls", "-la", "/var/db/hole/state"),
        f"=== the last {_LOG_LINES} lines of each file in /var/log/hole ===",
        bridge_log(_LOG_LINES),
    ])


def failure(what: str, result: subprocess.CompletedProcess[str] | None = None) -> str:
    """The text of a failure: `what`, how `result` ended, and what the Mac holds now."""
    ended = f": {describe(result)}" if result is not None else ""
    return f"{what}{ended}\n{held()}"
