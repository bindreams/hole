"""The machine's process-creation auditing, turned on for `test_bridge_children.py` and put back afterwards.

`save` keeps the machine's settings in `SAVED`, a fixed place under `target\\`, and `restore` puts them back from there.
The fixture that changes them restores them, and so does `hole-msi-cleanup` after a run whose teardown never ran.
"""

import json
import shutil

from conftest import REPO_ROOT
from support import run_bounded

# `auditpol`'s "Process Creation" subcategory, by GUID: its name is localized.
PROCESS_CREATION = "{0CCE922B-69AE-11D9-BED3-505054503030}"

SAVED = REPO_ROOT / "target" / ".hole-audit-settings-saved-by-the-msi-test-harness"
# A save that did not finish, or the remains of a restore that did: nothing on the machine depends on it.
_PARTIAL = SAVED.with_name(SAVED.name + ".partial")
_POLICY = "audit-policy.csv"
_COMMAND_LINES = "command-lines.json"

# The "Include command line in process creation events" policy.
_AUDIT_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
_INCLUDE_COMMAND_LINE = "ProcessCreationIncludeCmdLine_Enabled"


def auditpol(*args: str, phase: str) -> str:
    # `auditpol` writes in the OEM code page.
    return run_bounded(["auditpol", *args], phase, check=True, encoding="oem").stdout


def save() -> None:
    """Keep the machine's audit policy and command-line setting in `SAVED`. Fails when an earlier save is still there."""
    assert not SAVED.exists(), (
        f"an earlier run's audit settings are still saved at {SAVED}: run `cargo xtask run hole-msi-cleanup` to put "
        "them back"
    )
    command_lines = _read_command_line_setting()
    if _PARTIAL.exists():
        shutil.rmtree(_PARTIAL)
    _PARTIAL.mkdir(parents=True)
    (_PARTIAL / _COMMAND_LINES).write_text(json.dumps(command_lines))
    auditpol("/backup", f"/file:{_PARTIAL / _POLICY}", phase="saving the audit policy")
    _PARTIAL.rename(SAVED)


def enable() -> None:
    """Record every process creation (event 4688) with its command line. Call only after `save`."""
    import winreg  # Windows only

    _write_command_line_setting({"key": True, "value": [1, winreg.REG_DWORD]})
    auditpol(
        "/set", f"/subcategory:{PROCESS_CREATION}", "/success:enable", phase="turning on process-creation auditing"
    )


def restore() -> None:
    """Put back what `save` kept, then forget it. Does nothing when nothing is saved."""
    if _PARTIAL.exists():
        shutil.rmtree(_PARTIAL)
    if not SAVED.exists():
        return
    _write_command_line_setting(json.loads((SAVED / _COMMAND_LINES).read_text()))
    auditpol("/restore", f"/file:{SAVED / _POLICY}", phase="putting back the audit policy")
    # Renamed first, so an interrupted delete leaves no half of a save to put back.
    SAVED.rename(_PARTIAL)
    shutil.rmtree(_PARTIAL)


def _read_command_line_setting() -> dict:
    """`{"key": <the policy key exists>, "value": [<data>, <registry type>] or None}`."""
    import winreg  # Windows only

    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _AUDIT_KEY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
    except FileNotFoundError:
        return {"key": False, "value": None}
    with key:
        try:
            data, kind = winreg.QueryValueEx(key, _INCLUDE_COMMAND_LINE)
        except FileNotFoundError:
            return {"key": True, "value": None}
    assert kind == winreg.REG_DWORD, (
        f"HKLM\\{_AUDIT_KEY}\\{_INCLUDE_COMMAND_LINE} is registry type {kind}, not REG_DWORD: the harness saves only "
        "a DWORD, so set or delete it by hand"
    )
    return {"key": True, "value": [data, kind]}


def _write_command_line_setting(setting: dict) -> None:
    """Make the setting what `setting` (as `_read_command_line_setting` returns it) says."""
    import winreg  # Windows only

    access = winreg.KEY_ALL_ACCESS | winreg.KEY_WOW64_64KEY
    if setting["key"]:
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, _AUDIT_KEY, 0, access) as key:
            if setting["value"] is None:
                try:
                    winreg.DeleteValue(key, _INCLUDE_COMMAND_LINE)
                except FileNotFoundError:
                    pass
            else:
                data, kind = setting["value"]
                winreg.SetValueEx(key, _INCLUDE_COMMAND_LINE, 0, kind, data)
        return
    try:
        winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, _AUDIT_KEY, winreg.KEY_WOW64_64KEY)
    except FileNotFoundError:
        pass
