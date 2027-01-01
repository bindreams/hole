"""Shared fixtures for DMG installer tests."""

import json
import subprocess
import tempfile
import warnings
from collections.abc import Generator, Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from redacted_output import redact_output

import dmg_installer

# The `journey` marker (`tests/installed/journey_marker.py`, on `pythonpath`).
pytest_plugins = ["journey_marker"]

REPO_ROOT = dmg_installer._find_repo_root()

# A com.apple.quarantine xattr value matching the shape Brave writes for a
# downloaded .dmg, so Gatekeeper assesses the test bundle on the same code
# path as a real user install.
QUARANTINE_VALUE = "0381;6a0b6446;Brave;FAKE0000-0000-0000-0000-000000000000"


def _bindir_names(*flags: str) -> set[str]:
    """`cargo xtask bindir-names --os darwin <flags>`: the dmg lane builds via cargo, so the toolchain is present;
    `check=True` surfaces a missing toolchain loudly rather than silently skipping."""
    out = subprocess.run(
        ["cargo", "xtask", "bindir-names", "--os", "darwin", *flags],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    return set(json.loads(out.stdout))


def canonical_darwin_bindir() -> set[str]:
    """What the macOS app bundle must hold, from the single source of truth.

    Runs `cargo xtask bindir-names --os darwin --bundle` so the DMG payload is checked against
    `bindir::bundle_payload_names`, not a hand-restated copy (mirrors
    `msi-installer/tests/conftest.py::canonical_windows_bindir`). The plugins are not in it: `hole` embeds them.
    """
    return _bindir_names("--bundle")


def embedded_plugin_names() -> set[str]:
    """The plugins `hole` carries inside itself on macOS: the full BINDIR set minus the bundle set."""
    return _bindir_names() - _bindir_names("--bundle")


def copy_app_out_of_dmg(dmg: Path, install_dir: Path, tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Mount `dmg`, copy Hole.app into `install_dir`, which mirrors a drag into /Applications, extended attributes
    included, and detach it. Returns the copy.

    Flags align with the bridge cutover's DMG attach in `crates/bridge/src/cutover/extract.rs` (-nobrowse, -quiet,
    -mountpoint) and add -readonly + -noverify which only make sense for read-only test mounts.
    """
    mount_dir = tmp_path_factory.mktemp("mount")
    subprocess.run(
        ["hdiutil", "attach", "-nobrowse", "-readonly", "-noverify", "-quiet", "-mountpoint", str(mount_dir), str(dmg)],
        check=True,
    )
    try:
        src_app = mount_dir / "Hole.app"
        if not src_app.is_dir():
            raise dmg_installer.DmgTestError(f"Hole.app not found in DMG (looked in {mount_dir})")
        dst_app = install_dir / "Hole.app"
        subprocess.run(["ditto", str(src_app), str(dst_app)], check=True)
        return dst_app
    finally:
        r = subprocess.run(["hdiutil", "detach", str(mount_dir)], capture_output=True, text=True)
        if r.returncode != 0:
            warnings.warn(f"hdiutil detach {mount_dir} failed (rc={r.returncode}): {r.stderr.strip()}")


@pytest.fixture(scope="module")
def installed_app(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Hole.app copied out of the built DMG into a tmp dir and marked quarantined, so Gatekeeper's assessment runs in
    the same code path it would for a real download."""
    dmg = dmg_installer.find_built_dmg(REPO_ROOT)
    app = copy_app_out_of_dmg(dmg, tmp_path_factory.mktemp("install"), tmp_path_factory)
    subprocess.run(["xattr", "-w", "com.apple.quarantine", QUARANTINE_VALUE, str(app)], check=True)
    return app


# Where a person drags the app.
APPLICATIONS_APP = Path("/Applications/Hole.app")


@contextmanager
def app_in_applications(dmg: Path, tmp_path_factory: pytest.TempPathFactory) -> Iterator[Path]:
    """Hole.app copied out of `dmg` into /Applications, removed again at the end. It carries no quarantine mark: a
    module that wants one sets it."""
    if APPLICATIONS_APP.exists():
        pytest.fail(f"refusing to replace {APPLICATIONS_APP}, which this run did not put there", pytrace=False)
    try:
        yield copy_app_out_of_dmg(dmg, APPLICATIONS_APP.parent, tmp_path_factory)
    finally:
        subprocess.run(["rm", "-rf", str(APPLICATIONS_APP)], check=True)


@pytest.fixture(scope="module")
def applications_app(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Path]:
    """The built app in /Applications (`app_in_applications`)."""
    with app_in_applications(dmg_installer.find_built_dmg(REPO_ROOT), tmp_path_factory) as app:
        yield app


@pytest.fixture(scope="module")
def shared_folder() -> Iterator[Path]:
    """A folder every account can read and write, removed at the end."""
    # Not the user's own temporary folder, which no other account can enter.
    folder = Path(tempfile.mkdtemp(prefix="hole-e2e-", dir="/private/tmp"))
    folder.chmod(0o777)
    try:
        yield folder
    finally:
        # Root may have left files in it.
        subprocess.run(["sudo", "-n", "rm", "-rf", str(folder)], check=True)


@pytest.hookimpl(tryfirst=True)
def pytest_configure() -> None:
    redact_output()


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item: pytest.Item) -> Generator[None, pytest.TestReport, pytest.TestReport]:
    """A failed case of the installed product gets what the Mac holds when its text does not say it. A reading that
    fails is said there, and leaves the case's own text as it is."""
    report: pytest.TestReport = yield
    if report.failed and item.get_closest_marker("install_e2e") is not None:
        from macos_report import HEADING, held

        if HEADING not in report.longreprtext:
            try:
                state = held()
            except Exception as e:
                state = f"it could not be read: {type(e).__name__}: {e}"
            report.sections.append(("the Mac after the failure", state))
    return report


@pytest.fixture(scope="module")
def mounted_dmg(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Path]:
    """Build a hermetic layout-only DMG (dummy app) and mount it.

    Renders the background into a private tempdir (not the shared .cache/dmg) and
    assembles a dummy-app DMG via build_dmg_at — the `.DS_Store`/`.background.tiff`
    depend only on the shared `layout` constants, not the app payload, so no prior
    `cargo xtask build hole-dmg` is needed and no concurrent cache writer can race
    it. (Signing/payload tests keep using `installed_app`/`find_built_dmg`.)
    """
    from dmg_installer import build, layout

    bg_dir = tmp_path_factory.mktemp("layout-bg")
    subprocess.run(["cargo", "xtask", "dmg-background", "--out-dir", str(bg_dir)], cwd=REPO_ROOT, check=True)

    build_dir = tmp_path_factory.mktemp("layout-build")
    app = build_dir / layout.APP_NAME
    app.mkdir()
    (app / "placeholder").write_text("layout dummy\n")
    dmg = build_dir / "layout.dmg"
    build.build_dmg_at(REPO_ROOT, app, dmg, background_dir=bg_dir)

    mount_dir = tmp_path_factory.mktemp("layout-mount")
    subprocess.run(
        ["hdiutil", "attach", "-nobrowse", "-readonly", "-noverify", "-quiet", "-mountpoint", str(mount_dir), str(dmg)],
        check=True,
    )
    try:
        yield mount_dir
    finally:
        # Best-effort, but visible: a busy detach leaves a stale mount that can
        # break the next run's attach — surface it instead of swallowing it.
        r = subprocess.run(["hdiutil", "detach", str(mount_dir)], capture_output=True, text=True)
        if r.returncode != 0:
            warnings.warn(f"hdiutil detach {mount_dir} failed (rc={r.returncode}): {r.stderr.strip()}")
