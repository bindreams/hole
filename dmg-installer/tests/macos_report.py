"""What the Mac held when a case failed, for its report: routes, DNS, pf, the service and the end of its log.

The address of the case's server is that of this machine's default interface (`connect_journey.run_far_side`), which the
routes and pf's rules name: every text here has it replaced.
"""

import functools
import re
import subprocess

from macos_machine import MacMachine

from dmg_installer.installed_bridge import LAUNCHD_LABEL, describe, sudo

HEADING = "=== what the Mac holds ==="
_LOG_LINES = 300


def record(*command: str) -> str:
    """What `command` printed and how it exited, for the log: its output is read by no check."""
    r = subprocess.run(command, capture_output=True, text=True, errors="replace")
    return f"$ {' '.join(command)}    (exit {r.returncode})\n{r.stdout}{r.stderr}"


def log_tail() -> str:
    """The last lines of each file the installed bridge wrote under /var/log/hole."""
    r = sudo("sh", "-c", 'for f in /var/log/hole/*; do echo "--- $f"; tail -n "$1" "$f"; done', "sh", str(_LOG_LINES))
    return r.stdout + r.stderr


@functools.cache
def server_address() -> str:
    """The server's address. First read before any case changes the machine (`macos_install.install_bridge`)."""
    return MacMachine().default_interface_address()


def redacted(text: str) -> str:
    return re.sub(rf"(?<![\d.]){re.escape(server_address())}(?!\d)", "<server address>", text)


def held() -> str:
    return redacted(
        "\n".join([
            HEADING,
            record("netstat", "-rn"),
            record("scutil", "--dns"),
            record("sudo", "-n", "pfctl", "-s", "info"),
            record("sudo", "-n", "pfctl", "-s", "rules"),
            record("sudo", "-n", "pfctl", "-a", "*", "-s", "rules"),
            record("sudo", "-n", "launchctl", "print", f"system/{LAUNCHD_LABEL}"),
            record("sudo", "-n", "ls", "-la", "/var/db/hole/state"),
            f"=== the last {_LOG_LINES} lines of each file in /var/log/hole ===",
            log_tail(),
        ])
    )


def failure(what: str, result: subprocess.CompletedProcess[str] | None = None) -> str:
    """The text of a failure: `what`, how `result` ended, and what the Mac holds now."""
    ended = f": {describe(result)}" if result is not None else ""
    return f"{redacted(what + ended)}\n{held()}"
