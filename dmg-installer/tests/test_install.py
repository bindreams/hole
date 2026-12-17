"""Install the bridge from a quarantined copy of the app in /Applications, as a person's first Connect does.

A person downloads the DMG in a browser, which marks it quarantined, and drags Hole.app to /Applications; the copy's
files carry the mark. On the first Connect the First-Time Setup runs `hole bridge install` as root through osascript's
password prompt. Here the same command runs under `sudo`. The mark is the one a browser writes, not approved with Open
Anyway: a runner has no window to approve it in.

The case prints what Gatekeeper and launchd make of the app and of the helper the install copies out of it (`xattr`,
`spctl`, `codesign`, `launchctl print`), passing or failing, and checks what the install leaves: a root-owned helper
that launchd runs and nobody else can write, and the installing user, not root and never logged in again, a member of
`hole` whom the bridge's socket admits.
"""

import os
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest
from conftest import QUARANTINE_VALUE
from macos_install import (
    Bridge,
    Person,
    current_user,
    emit,
    install_bridge,
    is_member,
    read_job,
    record,
    send,
    STATUS_REQUEST,
)

from dmg_installer.installed_bridge import (
    GROUP,
    HELPER_PATH,
    LAUNCHD_LABEL,
    PLIST_PATH,
    SOCKET_PATH,
    bridge_log,
    describe,
)

pytestmark = pytest.mark.install_e2e


def gatekeeper_view(*paths: Path) -> str:
    """What the quarantine mark, Gatekeeper and the code signature say of each of `paths`."""
    return "\n".join(
        part
        for path in paths
        for part in (
            record("ls", "-l@", str(path)),
            record("xattr", "-l", str(path)),
            record("spctl", "--assess", "-vv", "--type", "execute", str(path)),
            record("codesign", "--verify", "--strict", "-vv", str(path)),
            record("codesign", "-dv", "--verbose=4", str(path)),
        )
    )


@pytest.fixture(scope="module")
def quarantined_install(
    request: pytest.FixtureRequest, applications_app: Path, shared_folder: Path
) -> Iterator[Bridge]:
    # Every file, as a copy out of a quarantined DMG carries it.
    subprocess.run(["xattr", "-r", "-w", "com.apple.quarantine", QUARANTINE_VALUE, str(applications_app)], check=True)
    binary = applications_app / "Contents" / "MacOS" / "hole"
    emit(request, f"=== the app before the install ===\n{gatekeeper_view(applications_app, binary)}")
    with install_bridge(request, applications_app, shared_folder) as bridge:
        yield bridge


@pytest.mark.journey(
    "install",
    differs="Copies the app to /Applications with a browser's quarantine mark that Open Anyway did not approve, and runs "
    "`hole bridge install` with `sudo`, where the First-Time Setup runs it through osascript's password prompt "
    "(bindreams/hole#1404, bindreams/hole#1210)",
)
def test_a_quarantined_app_installs_a_helper_the_person_reaches(
    request: pytest.FixtureRequest, quarantined_install: Bridge, shared_folder: Path
) -> None:
    assert os.geteuid() != 0, "the test runs as root, so it cannot show what the person meets"
    emit(
        request,
        "\n".join([
            "=== the helper the install left ===",
            gatekeeper_view(HELPER_PATH),
            record("sudo", "-n", "launchctl", "print", f"system/{LAUNCHD_LABEL}"),
            record("sudo", "-n", "cat", str(PLIST_PATH)),
            record("ls", "-l", str(SOCKET_PATH)),
        ]),
    )
    problems = []
    helper = HELPER_PATH.stat()
    if helper.st_uid != 0 or helper.st_mode & 0o022:
        problems.append(
            f"the root helper {HELPER_PATH} is owned by uid {helper.st_uid} with mode {oct(helper.st_mode)}: someone "
            "other than root can change what root runs"
        )
    user = current_user()
    if not is_member(user, GROUP):
        problems.append(f"the install did not make {user}, who ran it, a member of `{GROUP}`")
    person = Person(quarantined_install.hole)
    status = send(person, STATUS_REQUEST, shared_folder)
    if status.returncode != 0:
        problems.append(
            f"{user}, not root and in a process older than the install, cannot reach the bridge: a Status sent as them "
            f"{describe(status)}; this process's own connect to {SOCKET_PATH}: {person.refusal or 'accepted'}"
        )
    if problems:
        numbered = "\n".join(f"{n}. {problem}" for n, problem in enumerate(problems, 1))
        job = read_job()
        pytest.fail(f"the install is not right:\n{numbered}\n{job}\n=== bridge log ===\n{bridge_log()}", pytrace=False)
