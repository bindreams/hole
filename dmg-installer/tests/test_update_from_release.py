"""The update from Hole 0.7.2, the last release in which each account's app kept the settings, to the app under test.

The bridge of 0.7.2 has what the app sent with the last connect, and this Hole's bridge makes the system-wide settings
from that. The steps are `service_journeys`, shared with the Windows installer suite.

An in-app update takes only an archive signed with the release key, which a build in CI is not. Here the published
0.7.2 is installed from its DMG, its app in /Applications is replaced by the one under test, and `hole bridge install`
of the new app replaces the helper. It needs the internet.
"""

import platform
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from conftest import REPO_ROOT, app_in_applications, copy_app_out_of_dmg
from connect_journey import run_far_side
from macos_install import Bridge, install_bridge
from macos_machine import MacMachine
from releases import SETTINGS_IN_THE_APP, release_asset_url, released_asset
from service_journeys import settings_survive_the_update_journey

import dmg_installer

pytestmark = pytest.mark.install_e2e

# The file for each `platform.machine()`, with its SHA-256 from the release's `SHA256SUMS`.
RELEASE_DMGS = {
    "arm64": ("darwin-arm64.dmg", "a68637a196c7908dfafe6251aa8d9cdd7a7c253a9b10321af258e0a6b26b4f58"),
    "x86_64": ("darwin-amd64.dmg", "3e1f4856c15836a7ad3c61c331f4d83b7f0320dc97e0b19098a3e985eb1b679a"),
}


@pytest.fixture(scope="module")
def release_dmg() -> Path:
    """The published 0.7.2 for this Mac."""
    file, sha256 = RELEASE_DMGS[platform.machine()]
    return released_asset(release_asset_url(SETTINGS_IN_THE_APP, file), sha256)


@pytest.fixture
def release(
    release_dmg: Path, shared_folder: Path, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[tuple[Bridge, Callable[[], None]]]:
    """0.7.2, installed and running, and what updates it to the app under test."""
    with app_in_applications(release_dmg, tmp_path_factory) as app, install_bridge(app, shared_folder) as bridge:

        def update() -> None:
            subprocess.run(["rm", "-rf", str(app)], check=True)
            copy_app_out_of_dmg(dmg_installer.find_built_dmg(REPO_ROOT), app.parent, tmp_path_factory)
            bridge.install()

        yield bridge, update


@pytest.mark.journey(
    "update-from-last-release",
    differs="A script replaces the app in /Applications and runs `hole bridge install` with `sudo`, where a person "
    "chooses Install Update (bindreams/hole#1404); `hole bridge ipc-send` sends the app's requests, and the server has "
    "no plugin (bindreams/hole#1384)",
)
def test_the_settings_are_there_after_the_update(release: tuple[Bridge, Callable[[], None]]) -> None:
    """The person connects with the server they had, importing nothing."""
    bridge, update = release
    machine = MacMachine()
    # On loopback: 0.7.2 adds a route to a server at any other address.
    with run_far_side("none", bridge.folder, machine, listen="127.0.0.1") as server:
        settings_survive_the_update_journey(bridge.person.app(bridge.folder), server, machine, update)
