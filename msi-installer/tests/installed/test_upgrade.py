"""The upgrade over a running bridge service, and the uninstall that follows it on the shipped Restart Manager default;
then the install folder, which is always in Program Files.

A separate file, run after `test_lifecycle.py`: the upgrade refuses a machine with Hole on it, and the lifecycle's
module fixture keeps Hole installed until its last test.
"""

import hashlib
import json
import os
import shutil
import sys
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from pathlib import Path

import pytest
from member import ADMINISTRATORS_SID, UnelevatedMember
from rich.console import Console
from support import (
    BIN_DIR,
    BRIDGE_LOG,
    CLI_LOG,
    INSTALL_DIR,
    OTHER_DIR,
    RESTART_MANAGER_DISABLED,
    RESTART_MANAGER_PROPERTY,
    SERVICE,
    RestartManager,
    assert_custom_action_ran,
    assert_msiexec_stopped_a_running_bridge,
    assert_stop_came_from_the_uninstall,
    install_msi,
    install_run,
    log_dir,
    machine_path,
    machine_path_has,
    missing_canonical_files,
    plant_update_leftovers,
    read_autostart_entry,
    running_hole_processes,
    service_pid,
    take_log_baseline,
    wait_until_service_running,
    write_autostart_entry,
)
from support import gsudo_environment, msi_path, service_registered  # noqa: F401 (fixtures)
from windows_installer import installed_hole_product_codes, msi_product_code, set_msi_property

import msi_installer
from conftest import NS, REPO_ROOT, WXS_PATH, find_package

pytestmark = pytest.mark.system_wide


@pytest.fixture
def previous_hole(msi_path: Path, request: pytest.FixtureRequest) -> Iterator[str]:
    """Install a second MSI linked from the same staged files, with its bridge running; yield its ProductCode.

    That MSI is patched to carry `MSIRESTARTMANAGERCONTROL=Disable` in its own Property table: the upgrade's nested
    removal of it reads its package's properties, not the outer command line, and would otherwise have Restart Manager
    stop the bridge before the old `BridgeUninstall` ran.

    Teardown uninstalls whichever of the two products remains, with Restart Manager on, and checks Restart Manager shut
    the service down.
    """
    logs = log_dir()
    previous_msi = msi_installer.link_msi(logs / "hole-previous.msi")
    set_msi_property(previous_msi, RESTART_MANAGER_PROPERTY, RESTART_MANAGER_DISABLED)
    with install_run(
        request,
        previous_msi,
        install_log=logs / "msi-upgrade-previous-install.log",
        uninstall_log=logs / "msi-upgrade-uninstall.log",
        restart_manager=RestartManager.ON,
        installed_later=[msi_path],
    ) as (previous_code, _):
        yield previous_code


def test_upgrade_over_a_running_bridge(msi_path: Path, previous_hole: str):
    """The old product's `BridgeUninstall` stops the running service; the new one is registered and RUNNING after.

    The person's Start at Login entry, in the form the dashboard writes it, is as it was. The files in-place updates
    left are still there, for the teardown's uninstall to delete, except those of `hole.exe`: the new service deletes
    them when it starts.
    """
    import winreg  # Windows only

    log = log_dir() / "msi-upgrade-install.log"
    kept = [path for path in plant_update_leftovers() if not path.name.startswith("hole.exe.old-")]
    cli_log_baseline = take_log_baseline(CLI_LOG)
    write_autostart_entry(winreg.HKEY_CURRENT_USER)
    autostart = read_autostart_entry(winreg.HKEY_CURRENT_USER)
    install_msi(msi_path, log, RestartManager.OFF)

    assert read_autostart_entry(winreg.HKEY_CURRENT_USER) == autostart, "the upgrade changed the Start at Login entry"

    gone = [str(path) for path in kept if not path.exists()]
    assert not gone, f"the upgrade deleted files an update left: {gone}"

    assert installed_hole_product_codes() == [msi_product_code(msi_path)], "the upgrade must leave only the new product"
    assert service_registered(), f"{SERVICE} service not registered after the upgrade"
    wait_until_service_running()
    assert not missing_canonical_files(), "files the installer must install are missing after the upgrade"
    assert_msiexec_stopped_a_running_bridge(cli_log_baseline, log)
    assert_stop_came_from_the_uninstall(cli_log_baseline)
    assert_custom_action_ran(log, "BridgeUninstall")


# The install folder ===================================================================================================

CHANGE_RIGHTS = Path(__file__).with_name("change_rights.py")

# A release whose installer had a folder choice. It stays this one: later installers have none.
CHOOSABLE_FOLDER_RELEASE = (
    "https://github.com/bindreams/hole/releases/download/releases%2Fhole%2Fv0.7.1/hole-0.7.1-windows-amd64.msi"
)
CHOOSABLE_FOLDER_SHA256 = "51337a58f3f4b2fa92d288ea2e425ba71cfb3850a50fbd1c9254bc476192e0bb"

# An app started from the other folder would stay running: the run's own kill does not look there.
NO_LAUNCH = "SUPPRESS_LAUNCH=1"


@pytest.fixture(scope="module")
def choosable_folder_msi() -> Path:
    cached = REPO_ROOT / ".cache" / "installer-e2e" / CHOOSABLE_FOLDER_RELEASE.rsplit("/", 1)[1]
    if not cached.is_file() or hashlib.sha256(cached.read_bytes()).hexdigest() != CHOOSABLE_FOLDER_SHA256:
        cached.parent.mkdir(parents=True, exist_ok=True)
        msi_installer._download_file(CHOOSABLE_FOLDER_RELEASE, cached, CHOOSABLE_FOLDER_SHA256, Console(stderr=True))
    return cached


@pytest.fixture
def other_folder() -> Iterator[Path]:
    """`OTHER_DIR`, which does not exist yet. What an uninstall leaves there is removed, or the test errors.

    While a product is still installed, the folder stays, because an uninstall needs the files in it.
    """
    assert not OTHER_DIR.exists(), (
        f"{OTHER_DIR} is left from an earlier run: run `cargo xtask run hole-msi-cleanup`, then remove it by hand"
    )
    yield OTHER_DIR
    if OTHER_DIR.exists() and not installed_hole_product_codes():
        shutil.rmtree(OTHER_DIR)


def folder_properties(folder: Path) -> tuple[str, ...]:
    """The properties an installer up to 0.7.1 took its folders from."""
    return f"INSTALLFOLDER={folder}{os.sep}", f"BINDIR={folder / 'bin'}{os.sep}"


def directory_properties(folder: Path) -> tuple[str, ...]:
    """Each directory of this installer's install folder, by its id and by its id in capitals, set to its place in
    `folder`."""
    program_files = next(
        d
        for d in find_package(ET.parse(WXS_PATH).getroot()).iter(f"{{{NS['wix']}}}StandardDirectory")
        if d.get("Id") == "ProgramFiles64Folder"
    )
    places = {}
    below = [(child, folder) for child in program_files.findall("wix:Directory", NS)]
    while below:
        directory, place = below.pop()
        places[directory.attrib["Id"]] = place
        below += [(child, place / child.attrib["Name"]) for child in directory.findall("wix:Directory", NS)]
    return tuple(f"{name}={place}{os.sep}" for i, place in places.items() for name in (i, i.upper()))


def service_image() -> Path:
    """The file the running `HoleBridge` service was started from."""
    wait_until_service_running()
    pid = service_pid()
    images = [Path(process.path) for process in running_hole_processes() if process.pid == pid]
    assert len(images) == 1, f"the {SERVICE} service (pid {pid}) is not a running hole.exe: {images}"
    return images[0]


def rights_of_the_unelevated_person(paths: list[Path], environment: dict[str, str]) -> dict[str, str]:
    """What `change_rights.py` prints for `paths`, run as the signed-in person, not elevated.

    It is asked about the person's own scratch folder too: were they refused there, the other answers would show
    nothing.
    """
    scratch = log_dir() / "install-folder"
    shutil.rmtree(scratch, ignore_errors=True)
    scratch.mkdir(parents=True)
    person = UnelevatedMember(take_log_baseline(BRIDGE_LOG), environment, scratch)
    record = person.recorded_command(Path(sys.executable), str(CHANGE_RIGHTS), str(scratch), *map(str, paths))
    assert record["exit_code"] == 0, f"change_rights.py failed: {record}"
    assert ADMINISTRATORS_SID not in record["enabled_group_sids"], "the child is still an administrator"
    rights = json.loads(record["stdout"])
    assert rights[f"write {scratch}"] == "granted", f"the person may not write their own folder: {rights}"
    return {asked: answer for asked, answer in rights.items() if not asked.endswith(f" {scratch}")}


def test_install_ignores_the_folder_properties(msi_path: Path, other_folder: Path, request: pytest.FixtureRequest):
    """An install given another folder, by the names earlier installers took it from and by this installer's own
    directory ids, installs to Program Files."""
    stem = "msi-install-folder"
    with install_run(
        request,
        msi_path,
        install_log=log_dir() / f"{stem}-install.log",
        uninstall_log=log_dir() / f"{stem}-uninstall.log",
        restart_manager=RestartManager.OFF,
        install_properties=(*folder_properties(other_folder), *directory_properties(other_folder), NO_LAUNCH),
    ):
        assert service_image() == BIN_DIR / "hole.exe"
        assert not missing_canonical_files()
        assert not other_folder.exists()


def test_upgrade_moves_an_install_to_program_files(
    msi_path: Path,
    choosable_folder_msi: Path,
    other_folder: Path,
    gsudo_environment: dict[str, str],
    request: pytest.FixtureRequest,
):
    """An upgrade over a Hole in another folder, given that folder again, moves Hole to Program Files."""
    stem = "msi-move"
    with install_run(
        request,
        choosable_folder_msi,
        install_log=log_dir() / f"{stem}-previous-install.log",
        uninstall_log=log_dir() / f"{stem}-uninstall.log",
        restart_manager=RestartManager.OFF,
        installed_later=[msi_path],
        install_properties=(*folder_properties(other_folder), NO_LAUNCH),
    ):
        assert service_image() == other_folder / "bin" / "hole.exe", "the release ignored the folder it was given"

        install_msi(
            msi_path,
            log_dir() / f"{stem}-install.log",
            RestartManager.OFF,
            properties=(*folder_properties(other_folder), *directory_properties(other_folder)),
        )

        new_code = msi_product_code(msi_path)
        assert installed_hole_product_codes() == [new_code], "the upgrade must leave only the new product"
        image = service_image()
        installed = [image.parent.parent, image.parent, *sorted(image.parent.iterdir())]
        rights = rights_of_the_unelevated_person(installed, gsudo_environment)
        problems = [f"{asked}: {answer}" for asked, answer in rights.items() if answer != "refused"]
        if image != BIN_DIR / "hole.exe":
            problems.append(f"the service runs {image}, not a file of {INSTALL_DIR}")
        if other_folder.exists():
            problems.append(f"left in the old folder: {[str(p) for p in other_folder.rglob('*')]}")
        if not machine_path_has(BIN_DIR) or machine_path_has(other_folder):
            problems.append(f"the machine PATH is {machine_path()}")
        assert not problems, "\n".join(problems)
        assert not missing_canonical_files()
