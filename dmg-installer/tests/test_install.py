"""Install the bridge from a quarantined copy of the app in /Applications, as a person's first Connect does.

A person downloads the DMG in a browser, which marks it quarantined, and drags Hole.app to /Applications; the copy's
files carry the mark. On the first Connect the app finds no bridge, and its First-Time Setup runs `hole bridge install`
as root through osascript's password prompt. Here the same command runs under `sudo`. The mark is the one a browser
writes, not approved with Open Anyway: a runner has no window to approve it in.

The case prints what Gatekeeper and launchd make of the app and of the helper (`xattr`, `spctl`, `codesign`), passing
or failing.
"""

import os
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest
from conftest import QUARANTINE_VALUE
from connect_journey import numbered
from macos_install import Bridge, current_user, emit, hole_in, install_bridge, installing_person, is_member
from macos_report import failure, record

from dmg_installer.installed_bridge import GROUP, HELPER_PATH, PLIST_PATH, SOCKET_PATH, describe

pytestmark = pytest.mark.install_e2e

# `hole bridge status` (docs/reference/cli.md).
RUNNING, NOT_INSTALLED = 0, 2


def gatekeeper_view(*paths: Path) -> str:
    """What the quarantine mark, Gatekeeper and the code signature say of each of `paths`."""
    return "\n".join(
        record(*command, str(path))
        for path in paths
        for command in (
            ("ls", "-l@"),
            ("xattr", "-l"),
            ("spctl", "--assess", "-vv", "--type", "execute"),
            ("codesign", "--verify", "--strict", "-vv"),
            ("codesign", "-dv", "--verbose=4"),
        )
    )


@pytest.fixture(scope="module")
def quarantined_install(applications_app: Path, shared_folder: Path) -> Iterator[Bridge]:
    # Every file, as a copy out of a quarantined DMG carries it.
    subprocess.run(["xattr", "-r", "-w", "com.apple.quarantine", QUARANTINE_VALUE, str(applications_app)], check=True)
    hole = hole_in(applications_app)
    emit(f"=== the app before the install ===\n{gatekeeper_view(applications_app, hole)}")
    found = installing_person(hole).run("bridge", "status")
    assert found.returncode == NOT_INSTALLED, f"the app would not offer the install: {describe(found)}"
    with install_bridge(applications_app, shared_folder) as bridge:
        yield bridge


@pytest.mark.journey(
    "install",
    differs="Copies the app to /Applications with a browser's quarantine mark that Open Anyway did not approve, and runs "
    "`hole bridge install` with `sudo`, where the First-Time Setup runs it through osascript's password prompt "
    "(bindreams/hole#1404, bindreams/hole#1210)",
)
def test_a_quarantined_app_installs_a_helper_the_person_reaches(quarantined_install: Bridge) -> None:
    """The helper is root's alone and carries no mark, and the installing user, not root and not logged in again, is a
    member of `hole` whom the bridge admits."""
    assert os.geteuid() != 0, "the test runs as root, so it cannot show what the person meets"
    emit(
        "\n".join([
            "=== the helper the install left ===",
            gatekeeper_view(HELPER_PATH),
            record("sudo", "-n", "cat", str(PLIST_PATH)),
            record("ls", "-l", str(SOCKET_PATH)),
        ])
    )
    problems = []
    for path in (HELPER_PATH, PLIST_PATH):
        found = path.stat()
        if found.st_uid != 0 or found.st_mode & 0o022:
            problems.append(
                f"{path} is owned by uid {found.st_uid} with mode {oct(found.st_mode)}: someone other than root can "
                "change what root runs"
            )
    marks = subprocess.run(["xattr", str(HELPER_PATH)], capture_output=True, text=True)
    if marks.returncode != 0 or "com.apple.quarantine" in marks.stdout:
        problems.append(f"the helper carries the download's quarantine mark: {describe(marks)}")
    user = current_user()
    if not is_member(user, GROUP):
        problems.append(f"the install did not make {user}, who ran it, a member of `{GROUP}`")
    person = quarantined_install.person
    status = person.run("bridge", "status")
    if status.returncode != RUNNING:
        problems.append(f"`hole bridge status` does not say that the bridge runs: {describe(status)}")
    app = person.app(quarantined_install.folder)
    asked = app.send("Status")
    if asked.command.returncode != 0:
        problems.append(f"{person.who}, cannot reach the bridge: {asked.outcome}, {describe(asked.command)}")
    elif (connection := app.connection()) != "stopped":
        problems.append(f"the connection is {connection} after an install, with nobody asking for one")
    if problems:
        pytest.fail(failure(f"the install is not right:\n{numbered(problems)}"), pytrace=False)
