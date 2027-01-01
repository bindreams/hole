"""The install finds the person by itself: nobody names them in `SUDO_USER`, and they become a member of `hole`.

Hole then takes the owner of the console, or else the login name (`hole_bridge::group::installing_username`). The other
modules install under `sudo`, which sets `SUDO_USER`; that the First-Time Setup's password prompt sets it is not
measured.
"""

import re
import subprocess
from pathlib import Path

import pytest
from macos_install import User, current_user, emit, hole_in, install_bridge
from macos_report import record

from dmg_installer.installed_bridge import GROUP, describe, group_exists

pytestmark = pytest.mark.install_e2e


def group_members() -> list[str]:
    """The accounts in `hole`, as the local directory node lists them."""
    r = subprocess.run(["dscl", ".", "-read", f"/Groups/{GROUP}", "GroupMembership"], capture_output=True, text=True)
    assert r.returncode == 0, f"the members of `{GROUP}` could not be read: {describe(r)}"
    # A group with no member has no such key.
    listed = re.search(r"^GroupMembership:(.*)$", r.stdout, re.MULTILINE)
    return listed.group(1).split() if listed is not None else []


def test_an_install_that_is_told_no_account_admits_the_person_at_the_console(
    applications_app: Path, shared_folder: Path
) -> None:
    without = ("sudo", "-n", "env", "-u", "SUDO_USER")
    found = "\n".join([record("stat", "-f", "%Su", "/dev/console"), record(*without, "logname")])
    # An install that finds no account fails, and this says why.
    emit(f"=== the console's owner and the login name ===\n{found}")
    assert not group_exists(), f"`{GROUP}` is there before the install, so its members are not this install's"
    installer = User(hole_in(applications_app), "root with no `SUDO_USER`", without)
    with install_bridge(applications_app, shared_folder, installer):
        members = group_members()
    assert members == [current_user()], f"the install admitted {members}, not {current_user()}:\n{found}"
