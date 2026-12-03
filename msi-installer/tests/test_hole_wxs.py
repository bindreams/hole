"""Static validation tests for hole.wxs.

Parse the WiX source (hole.wxs) and verify structural correctness without building.
"""

import re
import xml.etree.ElementTree as ET

import pytest

from conftest import NS, REPO_ROOT, WXS_PATH, canonical_windows_bindir

# Known bind path variables passed via `-bindpath` to `wix build`.
KNOWN_BINDPATHS = {"BinDir", "IconDir", "LicenseDir"}

# Namespace for the WixUI extension elements (<ui:WixUI ...>).
UI_NS = "http://wixtoolset.org/schemas/v4/wxs/ui"

# GUID tests ===========================================================================================================


def _collect_component_guids(package: ET.Element) -> list[tuple[str, str]]:
    """Return (component_id, guid) pairs for all Components."""
    result = []
    for comp in package.iter(f"{{{NS['wix']}}}Component"):
        comp_id = comp.get("Id", "<anonymous>")
        guid = comp.get("Guid")
        if guid is not None:
            result.append((comp_id, guid))
    return result


UUID_RE = re.compile(r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$")


def test_guids_are_unique(package: ET.Element) -> None:
    pairs = _collect_component_guids(package)
    guids = [g for _, g in pairs]
    assert len(guids) == len(set(guids)), f"Duplicate component GUIDs: {[g for g in guids if guids.count(g) > 1]}"


def test_guids_are_valid_format(package: ET.Element) -> None:
    for comp_id, guid in _collect_component_guids(package):
        assert UUID_RE.match(guid), f"Component '{comp_id}' has invalid GUID format: {guid}"


# Directory reference tests ============================================================================================


def _collect_directory_ids(package: ET.Element) -> set[str]:
    """Collect all defined directory IDs (Directory and StandardDirectory elements)."""
    ids: set[str] = set()
    for tag in ("Directory", "StandardDirectory"):
        for elem in package.iter(f"{{{NS['wix']}}}{tag}"):
            dir_id = elem.get("Id")
            if dir_id:
                ids.add(dir_id)
    return ids


def test_custom_action_directories_defined(package: ET.Element) -> None:
    defined = _collect_directory_ids(package)
    for ca in package.iter(f"{{{NS['wix']}}}CustomAction"):
        dir_ref = ca.get("Directory")
        if dir_ref is not None:
            assert dir_ref in defined, f"CustomAction '{ca.get('Id')}' references undefined directory '{dir_ref}'"


def _collect_file_ids(package: ET.Element) -> set[str]:
    """Collect all File IDs defined in the WXS."""
    return {f.get("Id", "") for f in package.iter(f"{{{NS['wix']}}}File")}


def test_custom_actions_use_fileref(package: ET.Element) -> None:
    """Custom actions must use FileRef (Type 18), not Directory (Type 34).

    Type 34 fails to launch the exe from deferred custom actions (error 1721).
    Type 18 references the installed file directly by its File ID.
    """
    file_ids = _collect_file_ids(package)
    for ca in package.iter(f"{{{NS['wix']}}}CustomAction"):
        ca_id = ca.get("Id", "")
        assert ca.get("Directory") is None, (
            f"CustomAction '{ca_id}' uses Directory (Type 34) which fails in "
            "deferred execution. Use FileRef (Type 18) instead."
        )
        file_ref = ca.get("FileRef")
        if file_ref is not None:
            assert file_ref in file_ids, f"CustomAction '{ca_id}' references undefined File '{file_ref}'"


def test_install_dir_is_64bit(package: ET.Element) -> None:
    """Binary components must install under ProgramFiles64Folder, not ProgramFilesFolder."""
    std_dirs = [elem.get("Id") for elem in package.iter(f"{{{NS['wix']}}}StandardDirectory")]
    assert "ProgramFiles64Folder" in std_dirs, (
        f"Installation root must use ProgramFiles64Folder for 64-bit binaries. Found StandardDirectory IDs: {std_dirs}"
    )
    assert "ProgramFilesFolder" not in std_dirs, (
        "ProgramFilesFolder (32-bit) must not be used; use ProgramFiles64Folder"
    )


# File source tests ====================================================================================================

BINDPATH_RE = re.compile(r"!\(bindpath\.(\w+)\)")

# Elements that can bind a source path, mapped to the attribute they use.
# <File> uses Source; <Icon> uses SourceFile. Add new entries here when
# adding new source-bearing elements.
_SOURCE_BEARING_ELEMENTS = {
    "File": "Source",
    "Icon": "SourceFile",
}


def test_file_sources_use_known_bindpaths(package: ET.Element) -> None:
    for tag, attr in _SOURCE_BEARING_ELEMENTS.items():
        for elem in package.iter(f"{{{NS['wix']}}}{tag}"):
            source = elem.get(attr, "")
            for match in BINDPATH_RE.finditer(source):
                var_name = match.group(1)
                assert var_name in KNOWN_BINDPATHS, (
                    f"<{tag} Id='{elem.get('Id')}'> uses unknown bindpath variable '{var_name}'. "
                    f"Known: {KNOWN_BINDPATHS}"
                )


def test_wixvariable_values_use_known_bindpaths(package: ET.Element) -> None:
    for var_elem in package.iter(f"{{{NS['wix']}}}WixVariable"):
        value = var_elem.get("Value", "")
        for match in BINDPATH_RE.finditer(value):
            var_name = match.group(1)
            assert var_name in KNOWN_BINDPATHS, (
                f"WixVariable '{var_elem.get('Id')}' uses unknown bindpath variable "
                f"'{var_name}'. Known: {KNOWN_BINDPATHS}"
            )


# Custom action sequencing tests =======================================================================================


def _get_custom_entries(package: ET.Element) -> list[ET.Element]:
    """Return all <Custom> elements from InstallExecuteSequence."""
    seq = package.find("wix:InstallExecuteSequence", NS)
    assert seq is not None, "<InstallExecuteSequence> not found"
    return list(seq.findall("wix:Custom", NS))


def _is_install_condition(condition: str) -> bool:
    """Install conditions negate REMOVE (e.g. 'NOT REMOVE').

    An empty condition means "always run" and is not classified as install-only.
    """
    if not condition:
        return False
    return "NOT REMOVE" in condition


def _is_uninstall_condition(condition: str) -> bool:
    """Uninstall conditions test for REMOVE equality (e.g. 'REMOVE="ALL"').

    Note: XML entities like &quot; are resolved by the parser, so the
    condition string contains literal double-quotes at runtime.
    """
    return 'REMOVE="' in condition or "REMOVE~=" in condition


# CAs that launch the app after install — exempt from Return=check and After=InstallFiles rules.
_LAUNCH_CAS = {"LaunchApp"}

# Uninstall CAs whose failure must BLOCK rather than be ignored — see
# test_uninstall_cas_return_ignore.
_COVER_RELEASE_CAS = {"BridgeRelease"}


def test_install_cas_sequenced_after_install_files(package: ET.Element) -> None:
    """Every install CA (except launch CAs) must be transitively After='InstallFiles'."""
    customs = _get_custom_entries(package)

    # Build a map: action -> what it's After
    after_map: dict[str, str] = {}
    for custom in customs:
        action = custom.get("Action", "")
        after = custom.get("After")
        if after:
            after_map[action] = after

    install_cas = [c for c in customs if _is_install_condition(c.get("Condition", ""))]

    for custom in install_cas:
        action = custom.get("Action", "")
        if action in _LAUNCH_CAS:
            continue
        # Walk the After chain to verify it reaches InstallFiles
        visited: set[str] = set()
        current = action
        found = False
        while current in after_map and current not in visited:
            visited.add(current)
            target = after_map[current]
            if target == "InstallFiles":
                found = True
                break
            current = target

        assert found, f"Install CA '{action}' is not transitively After='InstallFiles'. Chain: {' -> '.join(visited)}"


def test_launch_ca_after_install_finalize(package: ET.Element) -> None:
    """Launch CAs must be After='InstallFinalize' and Return='asyncNoWait'."""
    cas = _ca_map(package)
    customs = _get_custom_entries(package)

    for custom in customs:
        action = custom.get("Action", "")
        if action not in _LAUNCH_CAS:
            continue
        assert custom.get("After") == "InstallFinalize", f"Launch CA '{action}' must be After='InstallFinalize'"
        ca = cas[action]
        assert ca.get("Return") == "asyncNoWait", f"Launch CA '{action}' must have Return='asyncNoWait'"
        assert ca.get("Impersonate") == "yes", (
            f"Launch CA '{action}' must have Impersonate='yes' to run as the installing user"
        )


def test_launch_ca_passes_no_arguments(package: ET.Element) -> None:
    """A bare launch shows the dashboard, so the launch CA must pass no arguments."""
    assert _LAUNCH_CAS, "no launch CAs configured to test"
    cas = _ca_map(package)
    for action in _LAUNCH_CAS:
        ca = cas[action]
        assert not ca.get("ExeCommand"), f"Launch CA '{action}' must pass no arguments; the dashboard is the default"


def test_uninstall_cas_sequenced_before_remove_files(package: ET.Element) -> None:
    """Every uninstall CA must be transitively anchored Before RemoveFiles.

    Each CA is Before='RemoveFiles' or Before another uninstall CA, and
    following that chain must terminate at RemoveFiles. Every hop is an
    explicit Before attribute, so the ordering stays solver-independent — the
    chain may be any length (it mirrors the install-side After walk).
    """
    customs = _get_custom_entries(package)
    uninstall_cas = [c for c in customs if _is_uninstall_condition(c.get("Condition", ""))]
    before_map = {c.get("Action", ""): c.get("Before") for c in uninstall_cas}

    for action, before in before_map.items():
        assert before is not None, (
            f"Uninstall CA '{action}' has no Before attribute (must be directly anchored before a standard action)"
        )

        visited: set[str] = set()
        current = action
        while current in before_map and current not in visited:
            visited.add(current)
            current = before_map[current]

        assert current == "RemoveFiles", (
            f"Uninstall CA '{action}' anchors to '{current}', not 'RemoveFiles'. "
            f"Chain followed: {visited}. Every uninstall CA must reach RemoveFiles "
            "through explicit Before hops (a cycle stops the walk early)."
        )


# Package attribute tests ==============================================================================================


def test_package_version_is_preprocessor_variable(package: ET.Element) -> None:
    version = package.get("Version")
    assert version == "$(ProductVersion)", f"Package Version should be '$(ProductVersion)', got '{version}'"


def test_major_upgrade_exists(package: ET.Element) -> None:
    mu = package.find("wix:MajorUpgrade", NS)
    assert mu is not None, "MajorUpgrade element is required for upgrade support"


def test_major_upgrade_allows_same_version(package: ET.Element) -> None:
    """Reinstalling the same version must not create duplicate uninstall entries."""
    mu = package.find("wix:MajorUpgrade", NS)
    assert mu is not None
    assert mu.get("AllowSameVersionUpgrades") == "yes", (
        "MajorUpgrade must have AllowSameVersionUpgrades='yes' to handle "
        "reinstalls of the same version without creating duplicate entries"
    )


def test_arp_product_icon_defined(package: ET.Element) -> None:
    """ARPPRODUCTICON must reference a declared <Icon> Id.

    Without this property, Windows's Add/Remove Programs UI falls back
    to a generic gray installer-box icon for the Hole entry.
    """
    icon_ids = {icon.get("Id", "") for icon in package.iter(f"{{{NS['wix']}}}Icon")}
    arp_property = None
    for prop in package.iter(f"{{{NS['wix']}}}Property"):
        if prop.get("Id") == "ARPPRODUCTICON":
            arp_property = prop
            break
    assert arp_property is not None, (
        "Missing <Property Id='ARPPRODUCTICON'>. Without it, the Add/Remove "
        "Programs entry shows a generic installer icon."
    )
    value = arp_property.get("Value", "")
    assert value in icon_ids, (
        f"ARPPRODUCTICON value '{value}' does not match any declared <Icon Id=...>. "
        f"Declared Icon Ids: {sorted(icon_ids)}"
    )


def test_media_template_embeds_cab(package: ET.Element) -> None:
    """<Package> must declare <MediaTemplate EmbedCab='yes'>.

    Without it, WiX v4+ defaults to external cabinets, which makes the
    .msi unusable when downloaded alone.
    """
    template = package.find("wix:MediaTemplate", NS)
    assert template is not None, (
        "<Package> must declare <MediaTemplate EmbedCab='yes'>. Without it "
        "WiX defaults to external cabs and the MSI fails to install when "
        "downloaded alone."
    )
    assert template.get("EmbedCab") == "yes", (
        f"<MediaTemplate> must set EmbedCab='yes', got EmbedCab='{template.get('EmbedCab')}'."
    )


# Launch-condition tests ===============================================================================================
#
# Hole's DNS bridge uses `SetInterfaceDnsSettings`, which is
# missing on Windows builds older than 19041 (version 2004, May 2020).
# The MSI must refuse to install on older builds rather than letting
# the bridge crash at first proxy-start.


def test_win10build_property_uses_registry_search(package: ET.Element) -> None:
    """The WIN10BUILD property must read HKLM CurrentBuildNumber.

    The Windows-version gate (Launch condition) reads from the
    `CurrentBuildNumber` registry value, which is a `REG_SZ` whose
    numeric content WiX's expression evaluator can compare as an
    integer. The bridge requires build >= 19041.
    """
    win10build = None
    for prop in package.iter(f"{{{NS['wix']}}}Property"):
        if prop.get("Id") == "WIN10BUILD":
            win10build = prop
            break
    assert win10build is not None, "Missing <Property Id='WIN10BUILD'> — the launch condition cannot evaluate"

    search = win10build.find("wix:RegistrySearch", NS)
    assert search is not None, "<Property Id='WIN10BUILD'> must contain a <RegistrySearch> child"
    assert search.get("Root") == "HKLM", f"RegistrySearch Root must be HKLM, got {search.get('Root')}"
    assert search.get("Key") == r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", (
        f"RegistrySearch Key must point at CurrentVersion, got {search.get('Key')}"
    )
    assert search.get("Name") == "CurrentBuildNumber", (
        f"RegistrySearch Name must be CurrentBuildNumber, got {search.get('Name')}"
    )
    assert search.get("Type") == "raw", (
        f"RegistrySearch Type must be 'raw' so the REG_SZ flows back numerically, got {search.get('Type')}"
    )


def test_launch_condition_requires_build_19041(package: ET.Element) -> None:
    """A <Launch> condition must gate install on WIN10BUILD >= 19041.

    Must be an integer comparison (no quotes around 19041) so MSI's
    expression evaluator coerces the REG_SZ to int. The 'Installed OR'
    prefix is required so uninstall + repair don't re-evaluate the gate
    on older builds where an old install already exists.
    """
    launches = list(package.iter(f"{{{NS['wix']}}}Launch"))
    assert launches, "No <Launch> condition in hole.wxs — Windows-version gate missing"

    matches = [el for el in launches if "WIN10BUILD" in (el.get("Condition") or "")]
    assert len(matches) == 1, (
        f"Expected exactly one <Launch> condition referencing WIN10BUILD, got {len(matches)}. "
        f"Conditions: {[el.get('Condition') for el in launches]}"
    )

    launch = matches[0]
    assert launch.get("Condition") == "Installed OR WIN10BUILD >= 19041", (
        f"Launch condition must be exactly 'Installed OR WIN10BUILD >= 19041' "
        f"(integer-shaped RHS — no quotes around 19041). Got: '{launch.get('Condition')}'"
    )
    message = launch.get("Message") or ""
    assert "2004" in message or "19041" in message, (
        f"Launch condition message must name the required Windows version "
        f"so end users can act on the refusal. Got: '{message}'"
    )


# Custom action attribute tests ========================================================================================


def test_deferred_cas_not_impersonated(package: ET.Element) -> None:
    for ca in package.iter(f"{{{NS['wix']}}}CustomAction"):
        if ca.get("Execute") == "deferred":
            assert ca.get("Impersonate") == "no", (
                f"Deferred CA '{ca.get('Id')}' must have Impersonate='no' to run with elevated privileges"
            )


def _ca_map(package: ET.Element) -> dict[str, ET.Element]:
    """Map CustomAction Id -> element."""
    return {ca.get("Id", ""): ca for ca in package.iter(f"{{{NS['wix']}}}CustomAction")}


def test_install_cas_return_check(package: ET.Element) -> None:
    cas = _ca_map(package)
    for custom in _get_custom_entries(package):
        if _is_install_condition(custom.get("Condition", "")):
            action = custom.get("Action", "")
            if action in _LAUNCH_CAS:
                continue
            ca = cas.get(action)
            assert ca is not None, f"Custom references undefined CA '{action}'"
            assert ca.get("Return") == "check", (
                f"Install CA '{action}' should have Return='check' to fail the install on error"
            )


def test_uninstall_cas_return_ignore(package: ET.Element) -> None:
    """Uninstall CAs must not block the uninstall — except the cover release.

    A leftover PATH entry or an undeleted service is untidy. A leftover
    fail-closed cover is a permanently blocked host: the WFP filters are
    persistent, the Base Filtering Engine re-adds them every boot, and
    RemoveFiles is about to delete the only binary that could remove them.
    That one failure is worth aborting for, so BridgeRelease is deliberately Return='check' and asserted separately by
    test_bridge_release_blocks_uninstall_on_failure.
    """
    cas = _ca_map(package)
    for custom in _get_custom_entries(package):
        if _is_uninstall_condition(custom.get("Condition", "")):
            action = custom.get("Action", "")
            if action in _COVER_RELEASE_CAS:
                continue
            ca = cas.get(action)
            assert ca is not None, f"Custom references undefined CA '{action}'"
            assert ca.get("Return") == "ignore", (
                f"Uninstall CA '{action}' should have Return='ignore' to avoid blocking uninstall"
            )


# Major-upgrade scheduling =============================================================================================
#
# `RemoveExistingProducts` has four legal placements and they differ in exactly
# the two properties this product depends on: whether a failed upgrade can
# restore the old product, and whether the old product is gone before the new
# product's files land. Hole needs both, and only one placement gives both.
#
# Sources (quoted in the assertions below):
#   RemoveExistingProducts Action — https://learn.microsoft.com/windows/win32/msi/removeexistingproducts-action
#   MajorUpgrade element — https://docs.firegiant.com/wix/schema/wxs/majorupgrade/

# Placements where RemoveExistingProducts runs INSIDE the upgrade's rollback
# transaction, or after it can no longer strand the host: a failed upgrade
# either reinstalls the old product or never removed it. `afterInstallValidate`
# — the WiX default when Schedule is omitted — is the one that is not on this
# list: it removes the old product in a separate transaction, so a failed
# upgrade leaves the machine with neither version installed.
_RESTORABLE_REMOVE_SCHEDULES = {
    "afterInstallInitialize",
    "afterInstallExecute",
    "afterInstallExecuteAgain",
    "afterInstallFinalize",
}

# Placements where the old product is fully removed BEFORE the new product's
# files are installed, so the old service (holding hole.exe open) is stopped by
# the old product's own BridgeUninstall before InstallFiles overwrites it, and
# the old product's PathRemove cannot run after the new product's PathAdd.
_PRE_INSTALLFILES_REMOVE_SCHEDULES = {"afterInstallValidate", "afterInstallInitialize"}


def _major_upgrade(package: ET.Element) -> ET.Element:
    mu = package.find("wix:MajorUpgrade", NS)
    assert mu is not None, "<MajorUpgrade> element not found"
    return mu


def test_major_upgrade_removal_is_undone_when_the_upgrade_fails(package: ET.Element) -> None:
    """A failed upgrade must not leave covers armed with no hole.exe on disk.

    The upgrade path deliberately keeps the fail-closed covers engaged:
    BridgeUninstall passes `--keep-covers` and BridgeRelease is skipped under
    UPGRADINGPRODUCTCODE, because the standing cover is what holds the
    update-cutover gap. That is only survivable if a failed upgrade puts the
    old product back — the covers are persistent WFP filters the Base Filtering
    Engine re-adds every boot, and hole.exe is the only thing that can remove
    them.

    With the WiX default (`afterInstallValidate`) RemoveExistingProducts runs
    outside the new install's transaction, so a failed upgrade leaves neither
    version installed: covers armed, no binary, no in-band way back.
    """
    schedule = _major_upgrade(package).get("Schedule")
    assert schedule is not None, (
        "MajorUpgrade must set Schedule explicitly; the default (afterInstallValidate) "
        "removes the old product outside the upgrade's rollback transaction, so a failed "
        "upgrade strands armed covers with no hole.exe"
    )
    assert schedule in _RESTORABLE_REMOVE_SCHEDULES, (
        f"Schedule='{schedule}' cannot restore the old product after a failed upgrade. "
        f"Allowed: {sorted(_RESTORABLE_REMOVE_SCHEDULES)}"
    )


def test_major_upgrade_removes_the_old_product_before_the_new_files_land(package: ET.Element) -> None:
    """The old service must be stopped before InstallFiles replaces its image.

    BridgeUninstall runs inside the old product's removal and is what releases
    the running bridge's hold on hole.exe. Scheduling the removal at or after
    InstallExecute installs the new files first — over a live service — and
    runs the old product's PathRemove after the new product's PathAdd, undoing
    it.
    """
    schedule = _major_upgrade(package).get("Schedule")
    assert schedule in _PRE_INSTALLFILES_REMOVE_SCHEDULES, (
        f"Schedule='{schedule}' removes the old product at or after InstallExecute, so the new "
        f"files are written over a running service and the old product's PathRemove trails the "
        f"new product's PathAdd. Allowed: {sorted(_PRE_INSTALLFILES_REMOVE_SCHEDULES)}"
    )


# Fail-closed cover release ============================================================================================


def test_bridge_release_blocks_uninstall_on_failure(package: ET.Element) -> None:
    """A cover release that fails must abort before RemoveFiles deletes hole.exe."""
    ca = _ca_map(package).get("BridgeRelease")
    assert ca is not None, "BridgeRelease CA must exist so uninstall releases the kill switch"
    assert ca.get("Return") == "check", (
        "BridgeRelease must be Return='check': proceeding into RemoveFiles after a "
        "failed release leaves persistent WFP filters with no binary left to remove them"
    )
    assert ca.get("ExeCommand", "").startswith("bridge release-covers"), ca.get("ExeCommand")
    assert ca.get("Execute") == "deferred"
    assert ca.get("Impersonate") == "no", "the release needs elevation to reach WFP"


def test_bridge_release_is_skipped_on_major_upgrade(package: ET.Element) -> None:
    """Disarming across an upgrade would defeat the cover that holds the cutover gap.

    RemoveExistingProducts uninstalls the old product with REMOVE=ALL, so only
    UPGRADINGPRODUCTCODE distinguishes an upgrade from a real uninstall.
    """
    entries = {c.get("Action", ""): c for c in _get_custom_entries(package)}
    release = entries.get("BridgeRelease")
    assert release is not None, "BridgeRelease must be sequenced"
    assert "NOT UPGRADINGPRODUCTCODE" in release.get("Condition", ""), (
        "BridgeRelease must skip the upgrade path — the standing cover must survive "
        "the cutover gap for the new bridge to re-adopt"
    )


def test_bridge_uninstall_runs_on_upgrade_and_keeps_covers(package: ET.Element) -> None:
    """The service teardown must run on an upgrade, but must not disarm anything.

    The old service has to release its image before RemoveFiles replaces it, so
    BridgeUninstall carries no upgrade guard — `--keep-covers` is what stops it
    from disarming the kill switch on that path.
    """
    entries = {c.get("Action", ""): c for c in _get_custom_entries(package)}
    teardown = entries.get("BridgeUninstall")
    assert teardown is not None, "BridgeUninstall must be sequenced"
    assert "UPGRADINGPRODUCTCODE" not in teardown.get("Condition", ""), (
        "BridgeUninstall must run during RemoveExistingProducts so the old service stops before its image is replaced"
    )
    ca = _ca_map(package).get("BridgeUninstall")
    assert ca is not None
    assert ca.get("ExeCommand", "").startswith("bridge uninstall --keep-covers"), (
        "without --keep-covers the upgrade path silently disarms the kill switch"
    )


def test_bridge_release_follows_the_service_teardown(package: ET.Element) -> None:
    """The release must run against a dead bridge, and before PATH is stripped.

    Clearing a cover out of process under a LIVE bridge leaves its posture
    claiming a cover that no longer exists, and the next covered start skips
    re-engagement on that claim. PathRemove trails the release because it is
    deferred with no rollback partner: an aborted release must not leave the
    PATH entry stripped.
    """
    entries = {c.get("Action", ""): c for c in _get_custom_entries(package)}
    assert entries["BridgeUninstall"].get("Before") == "BridgeRelease"
    assert entries["BridgeRelease"].get("Before") == "RemoveAutostart"
    assert entries["RemoveAutostart"].get("Before") == "EndProcesses"
    assert entries["EndProcesses"].get("Before") == "RemoveAutostartAgain"
    assert entries["RemoveAutostartAgain"].get("Before") == "PathRemove"
    assert entries["PathRemove"].get("Before") == "RemoveFiles"


def test_uninstall_ends_every_process_running_hole_exe(package: ET.Element) -> None:
    """No `hole.exe` outlives an uninstall: Windows Installer leaves a process whose image it removes running."""
    ca = _ca_map(package).get("EndProcesses")
    assert ca is not None, "EndProcesses CA must exist so the uninstall ends the app"
    assert ca.get("FileRef") == "hole.exe", "it must run the hole.exe whose processes it ends"
    assert ca.get("ExeCommand", "").startswith("end-processes "), ca.get("ExeCommand")
    assert ca.get("ExeCommand", "").endswith(r' --log-dir "[CommonAppDataFolder]hole\logs"'), ca.get("ExeCommand")
    assert ca.get("Execute") == "deferred"
    assert ca.get("Impersonate") == "no", "ending another user's or an elevated app needs LocalSystem"
    assert ca.get("Return") == "ignore"


def test_an_upgrade_leaves_the_app_running(package: ET.Element) -> None:
    """The old product's removal inside an upgrade must not end the app: it relaunches itself on the new version
    (`selfheal`), and `LaunchApp` does not run on an upgrade to start another."""
    entries = {c.get("Action", ""): c for c in _get_custom_entries(package)}
    end = entries.get("EndProcesses")
    assert end is not None, "EndProcesses must be sequenced"
    assert end.get("Condition") == 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE', end.get("Condition")


# The same deletion before `EndProcesses`, so a sign-in finds no entry to start an app from, and after it, for an entry
# an app it ended wrote back.
_REMOVE_AUTOSTART_CAS = ["RemoveAutostart", "RemoveAutostartAgain"]


@pytest.mark.parametrize("action", _REMOVE_AUTOSTART_CAS)
def test_uninstall_deletes_every_start_on_login_entry(package: ET.Element, action: str) -> None:
    """No account keeps a start-on-login entry naming the deleted `hole.exe`.

    The app writes them at run time, in HKLM or in each person's own hive, so only LocalSystem reaches them all. A value
    left behind is untidy, not a lockout.
    """
    ca = _ca_map(package).get(action)
    assert ca is not None, f"{action} CA must exist so the uninstall deletes the start-on-login entries"
    assert ca.get("FileRef") == "hole.exe"
    assert ca.get("ExeCommand", "").startswith("remove-autostart "), ca.get("ExeCommand")
    assert ca.get("ExeCommand", "").endswith(r' --log-dir "[CommonAppDataFolder]hole\logs"'), ca.get("ExeCommand")
    assert ca.get("Execute") == "deferred"
    assert ca.get("Impersonate") == "no", "another account's hive and HKLM need LocalSystem"
    assert ca.get("Return") == "ignore"


@pytest.mark.parametrize("action", _REMOVE_AUTOSTART_CAS)
def test_an_upgrade_keeps_the_start_on_login_setting(package: ET.Element, action: str) -> None:
    """The old product's removal inside an upgrade must leave the person's Start at Login setting as it was."""
    entries = {c.get("Action", ""): c for c in _get_custom_entries(package)}
    remove = entries.get(action)
    assert remove is not None, f"{action} must be sequenced"
    assert remove.get("Condition") == 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE', remove.get("Condition")


def test_bridge_uninstall_has_a_rollback_partner(package: ET.Element) -> None:
    """An aborted uninstall must not leave the service torn down.

    BridgeUninstall stops and deregisters the bridge, and the very next action
    (BridgeRelease) is Return='check' — so a failed release rolls the uninstall
    back over a product whose service is already gone. Without a rollback
    partner the product is still installed but no longer running, and nothing
    restores it.

    MSI ignores a rollback action's return value, so this can only add
    recovery, never block one.
    """
    entries = {c.get("Action", ""): c for c in _get_custom_entries(package)}
    rollback = entries.get("BridgeUninstallRollback")
    assert rollback is not None, (
        "BridgeUninstallRollback must be sequenced; without it a rolled-back uninstall "
        "leaves the bridge stopped and deregistered with the product still installed"
    )
    assert rollback.get("Before") == "BridgeUninstall", (
        "a rollback action must be scripted immediately before the deferred action it undoes, "
        f"got Before='{rollback.get('Before')}'"
    )

    ca = _ca_map(package).get("BridgeUninstallRollback")
    assert ca is not None, "BridgeUninstallRollback CA must be defined"
    assert ca.get("Execute") == "rollback", f"must run in the rollback script, got Execute='{ca.get('Execute')}'"
    assert ca.get("Impersonate") == "no", "re-registering a service needs the elevated server context"
    assert ca.get("ExeCommand") == _ca_map(package)["BridgeInstall"].get("ExeCommand"), (
        "the rollback must re-run exactly what the install CA runs, or the restored state "
        "is not the state the uninstall found"
    )


def test_bridge_cas_pass_the_shared_log_dir(package: ET.Element) -> None:
    """Every `bridge install|release-covers|uninstall` action logs to one place.

    Without --log-dir the CLI's gui-cli.log lands in the profile of whichever
    account the action runs as, which nobody looking at a failed install knows
    to open. The path is quoted (ExeCommand is appended to the quoted hole.exe
    path as one command line) and has no trailing backslash, which would escape
    the closing quote.
    """
    wanted = r' --log-dir "[CommonAppDataFolder]hole\logs"'
    bridge_cas = {
        ca_id: ca
        for ca_id, ca in _ca_map(package).items()
        if ca.get("ExeCommand", "").split()[:2]
        in (["bridge", "install"], ["bridge", "release-covers"], ["bridge", "uninstall"])
    }
    assert set(bridge_cas) == {"BridgeInstall", "BridgeRelease", "BridgeUninstall", "BridgeUninstallRollback"}, (
        f"unexpected set of bridge CAs: {sorted(bridge_cas)}"
    )
    for ca_id, ca in bridge_cas.items():
        command = ca.get("ExeCommand", "")
        assert command.endswith(wanted), f"{ca_id} must end with{wanted!r}, got {command!r}"


def test_bridge_release_has_an_override(package: ET.Element) -> None:
    """Return='check' must not be able to make the product unremovable.

    A release that can never succeed (BFE stopped, hole.exe quarantined) would
    otherwise block every uninstall attempt forever.
    """
    entries = {c.get("Action", ""): c for c in _get_custom_entries(package)}
    condition = entries["BridgeRelease"].get("Condition", "")
    assert 'NOT (LEAVE_NETWORK_BLOCKED="1")' in condition, (
        f"only LEAVE_NETWORK_BLOCKED=1 may skip the release (=0 must not): {condition!r}"
    )

    props = {p.get("Id"): p for p in package.iter(f"{{{NS['wix']}}}Property")}
    prop = props.get("LEAVE_NETWORK_BLOCKED")
    assert prop is not None, "the override property must be declared"
    assert prop.get("Secure") == "yes", (
        "a public property must be Secure to survive into the deferred execute sequence under UAC"
    )


# Shortcut component tests =============================================================================================


def test_shortcut_registry_uses_hkcu(package: ET.Element) -> None:
    """Shortcut components must use HKCU for their KeyPath registry value.

    Start Menu shortcuts are per-user artifacts. Using HKLM for the KeyPath
    triggers ICE38, ICE43, and ICE57 (mixed per-user/per-machine data).
    """
    for comp in package.iter(f"{{{NS['wix']}}}Component"):
        shortcuts = list(comp.iter(f"{{{NS['wix']}}}Shortcut"))
        if not shortcuts:
            continue

        comp_id = comp.get("Id", "<anonymous>")
        for reg in comp.iter(f"{{{NS['wix']}}}RegistryValue"):
            if reg.get("KeyPath") == "yes":
                root = reg.get("Root", "")
                assert root == "HKCU", (
                    f"Shortcut component '{comp_id}' has KeyPath RegistryValue "
                    f"with Root='{root}'; must be 'HKCU' to avoid ICE38/ICE43/ICE57"
                )


# Component key path tests =============================================================================================


def test_every_component_has_key_path(package: ET.Element) -> None:
    for comp in package.iter(f"{{{NS['wix']}}}Component"):
        comp_id = comp.get("Id", "<anonymous>")
        key_path_children = [child for child in comp if child.get("KeyPath") == "yes"]
        assert len(key_path_children) == 1, (
            f"Component '{comp_id}' must have exactly one child with KeyPath='yes', found {len(key_path_children)}"
        )


# UI property tests ====================================================================================================


def _find_property(package: ET.Element, prop_id: str) -> ET.Element | None:
    for prop in package.iter(f"{{{NS['wix']}}}Property"):
        if prop.get("Id") == prop_id:
            return prop
    return None


def _find_component(package: ET.Element, comp_id: str) -> ET.Element | None:
    for comp in package.iter(f"{{{NS['wix']}}}Component"):
        if comp.get("Id") == comp_id:
            return comp
    return None


def test_install_start_menu_default_is_on(package: ET.Element) -> None:
    """Silent auto-update path: defaulting to 1 preserves existing users' Start Menu shortcut."""
    prop = _find_property(package, "INSTALL_START_MENU")
    assert prop is not None, "Property INSTALL_START_MENU is required"
    assert prop.get("Value") == "1", (
        f"INSTALL_START_MENU must default to '1' for upgrade safety (auto-updater runs silent); "
        f"got '{prop.get('Value')}'"
    )
    assert prop.get("Secure") == "yes", (
        "Public properties driving Component conditions must be Secure='yes' to "
        "propagate from UI sequence to deferred execute sequence"
    )


def test_install_desktop_icon_default_is_off(package: ET.Element) -> None:
    """Silent auto-update path: defaulting to 0 prevents surprise desktop icons on upgrade."""
    prop = _find_property(package, "INSTALL_DESKTOP_ICON")
    assert prop is not None, "Property INSTALL_DESKTOP_ICON is required"
    assert prop.get("Value") == "0", (
        f"INSTALL_DESKTOP_ICON must default to '0' for upgrade safety; got '{prop.get('Value')}'"
    )
    assert prop.get("Secure") == "yes", (
        "Public properties driving Component conditions must be Secure='yes' to "
        "propagate from UI sequence to deferred execute sequence"
    )


def test_start_menu_shortcut_is_conditioned_on_property(package: ET.Element) -> None:
    comp = _find_component(package, "StartMenuShortcut")
    assert comp is not None
    condition = comp.get("Condition", "")
    assert 'INSTALL_START_MENU="1"' in condition, (
        f"StartMenuShortcut must be conditioned on INSTALL_START_MENU; got Condition='{condition}'"
    )


def test_desktop_shortcut_is_conditioned_on_property(package: ET.Element) -> None:
    comp = _find_component(package, "DesktopShortcut")
    assert comp is not None
    condition = comp.get("Condition", "")
    assert 'INSTALL_DESKTOP_ICON="1"' in condition, (
        f"DesktopShortcut must be conditioned on INSTALL_DESKTOP_ICON; got Condition='{condition}'"
    )


def test_shortcut_components_have_distinct_registry_names(package: ET.Element) -> None:
    """Each shortcut component must own its own HKCU KeyPath.

    Two components sharing Software\\Hole\\Installed would race during uninstall —
    whichever runs last would no-op when the regkey is already gone, leaving its
    shortcut orphaned.
    """
    names: dict[str, str] = {}  # registry name -> component id
    for comp_id in ("StartMenuShortcut", "DesktopShortcut"):
        comp = _find_component(package, comp_id)
        assert comp is not None, f"Component '{comp_id}' missing"
        reg = next(
            (r for r in comp.iter(f"{{{NS['wix']}}}RegistryValue") if r.get("KeyPath") == "yes"),
            None,
        )
        assert reg is not None, f"Component '{comp_id}' has no KeyPath RegistryValue"
        name = reg.get("Name", "")
        assert name not in names, (
            f"Components '{comp_id}' and '{names[name]}' share HKCU registry Name='{name}' "
            "as KeyPath. Each component must own a distinct registry value."
        )
        names[name] = comp_id


def test_ui_extension_referenced(package: ET.Element) -> None:
    """WixUI_InstallDir dialog set must be activated via <ui:WixUI>."""
    wixui = package.find(f"{{{UI_NS}}}WixUI")
    assert wixui is not None, "<ui:WixUI> element is required to activate the dialog set"
    assert wixui.get("Id") == "WixUI_InstallDir", f"Expected WixUI Id='WixUI_InstallDir'; got '{wixui.get('Id')}'"
    assert wixui.get("InstallDirectory") == "INSTALLFOLDER", (
        f"InstallDirectory must bind picker to INSTALLFOLDER; got '{wixui.get('InstallDirectory')}'"
    )


def test_wixui_license_rtf_bindpath(package: ET.Element) -> None:
    """The License dialog reads license.rtf from the LicenseDir bindpath."""
    for var in package.iter(f"{{{NS['wix']}}}WixVariable"):
        if var.get("Id") == "WixUILicenseRtf":
            value = var.get("Value", "")
            assert "!(bindpath.LicenseDir)" in value, (
                f"WixUILicenseRtf must reference !(bindpath.LicenseDir); got '{value}'"
            )
            assert value.endswith("license.rtf"), f"WixUILicenseRtf must point to license.rtf; got '{value}'"
            return
    raise AssertionError("WixVariable Id='WixUILicenseRtf' is required for the License dialog")


def test_main_feature_wraps_all_component_groups(package: ET.Element) -> None:
    """A single hidden Feature must group all components for the dialog set."""
    feature = next(
        (f for f in package.iter(f"{{{NS['wix']}}}Feature") if f.get("Id") == "Main"),
        None,
    )
    assert feature is not None, "<Feature Id='Main'> is required"
    refs = {ref.get("Id") for ref in feature.iter(f"{{{NS['wix']}}}ComponentGroupRef")}
    expected = {"BinaryComponents", "ShortcutComponents", "DesktopShortcutComponents"}
    assert refs == expected, f"Feature 'Main' must reference exactly {expected}; got {refs}"


# Notices file tests ===================================================================================================

# NOTICES.md's component code; fixed so an upgrade replaces the installed file.
NOTICES_COMPONENT_GUID = "F6A7B8C9-D0E1-2345-F012-456789012345"


def test_notices_md_component_exists(package: ET.Element) -> None:
    """NOTICES.md ships in the install folder, under the component code earlier releases gave it."""
    comp = _find_component(package, "NoticesMd")
    assert comp is not None, "Component 'NoticesMd' is required: every updater from 0.3.0 requires NOTICES.md"
    assert comp.get("Guid", "").upper() == NOTICES_COMPONENT_GUID, (
        f"NoticesMd keeps the component code of releases 0.2.0 to 0.7.0; got '{comp.get('Guid')}'"
    )
    file_elem = next(
        (f for f in comp.iter(f"{{{NS['wix']}}}File") if f.get("Id") == "NOTICES.md"),
        None,
    )
    assert file_elem is not None, "NoticesMd component must contain <File Id='NOTICES.md'>"
    source = file_elem.get("Source", "")
    assert source == "!(bindpath.BinDir)\\NOTICES.md", (
        f"NOTICES.md File Source must be BinDir\\NOTICES.md; got '{source}'"
    )


# BINDIR conformance tests =============================================================================================
#
# Guards the staging->packaging boundary: every file `cargo xtask stage` puts
# in BINDIR must have a <File> in hole.wxs, or WiX silently drops it from the
# MSI.


def _wxs_bindir_file_basenames(package: ET.Element) -> set[str]:
    """Basenames of every <File> sourced from the BinDir bindpath.

    Captures only the last path segment so a future nested Source
    (`...BinDir)\\sub\\x.exe`) still compares against the flat
    bindir_dest_names. The staged BINDIR is flat (stage.rs rejects
    separators in dest_name), so today every match is already a basename.
    """
    names: set[str] = set()
    for f in package.iter(f"{{{NS['wix']}}}File"):
        m = re.search(r"!\(bindpath\.BinDir\)\\([^\\]+)$", f.get("Source", ""))
        if m:
            names.add(m.group(1))
    return names


def test_wxs_files_match_canonical_bindir(package: ET.Element) -> None:
    """hole.wxs <File> set must equal the canonical Windows bindir_files()."""
    expected = canonical_windows_bindir()
    actual = _wxs_bindir_file_basenames(package)
    assert actual == expected, (
        f"hole.wxs <File> set diverges from bindir_files(): missing={expected - actual}, extra={actual - expected}"
    )


def test_galoshes_component_exists(package: ET.Element) -> None:
    """galoshes.exe must ship in the MSI."""
    comp = _find_component(package, "Galoshes")
    assert comp is not None, "Component 'Galoshes' is required to ship the galoshes plugin"
    file_elem = next(
        (f for f in comp.iter(f"{{{NS['wix']}}}File") if f.get("Id") == "galoshes.exe"),
        None,
    )
    assert file_elem is not None, "Galoshes component must contain <File Id='galoshes.exe'>"
    assert "!(bindpath.BinDir)" in file_elem.get("Source", "")


# Update leftover tests ================================================================================================
#
# An in-place update renames every bundled file aside and unpacks its payload into a folder beside them
# (crates/bridge/src/cutover/). Windows Installer installed none of it, so only RemoveFile rows take it away.


def _rust_string_constant(source: str, name: str) -> str:
    """The value of the first `const <name>: &str = "...";` in `source`, a path from the repo root."""
    text = (REPO_ROOT / source).read_text(encoding="utf-8")
    m = re.search(rf'const {name}: &str = "([^"]+)";', text)
    assert m is not None, f"no string constant {name} in {source}"
    return m.group(1)


def _wix(package: ET.Element, tag: str) -> list[ET.Element]:
    return list(package.iter(f"{{{NS['wix']}}}{tag}"))


def _directory(package: ET.Element, directory_id: str) -> tuple[ET.Element, str]:
    """The `<Directory>` with this Id, and the Id of the folder it is declared in."""
    for parent in (*_wix(package, "Directory"), *_wix(package, "StandardDirectory")):
        for child in parent.findall("wix:Directory", NS):
            if child.get("Id") == directory_id:
                return child, parent.get("Id", "")
    raise AssertionError(f"<Directory Id='{directory_id}'> is not declared")


def _rust_module_sources(module: str) -> str:
    """The text of `<module>.rs` and of every Rust source under `<module>/`, its tests left out. `module` is a path from
    the repo root."""
    submodules = sorted(p for p in (REPO_ROOT / module).rglob("*.rs") if not p.stem.endswith("_tests"))
    assert submodules, f"no Rust source in {module}"
    return "\n".join(p.read_text(encoding="utf-8") for p in (REPO_ROOT / f"{module}.rs", *submodules))


def _released_archive_name() -> tuple[str, str]:
    """What the Windows update archive's name has before its version and after it, from the xtask test that pins it."""
    text = (REPO_ROOT / "xtask/src/stage_release_tests.rs").read_text(encoding="utf-8")
    m = re.search(r'assert_eq!\(archive\.name, "([^"]*)1\.2\.3([^"]*-windows-[^"]*)"\)', text)
    assert m is not None, "no test pins the name of the Windows update archive"
    return m.group(1), m.group(2)


def test_uninstall_deletes_every_file_an_update_left(package: ET.Element) -> None:
    """Exactly these names: what an update renames aside from each bundled file, each bundled file it unpacked, and the
    archive it copied. A version starts with a number and a dot; a person's `NOTICES.md.old-backup` does not, and
    stays. (`*.*.*` would match it: Windows reads `.*` at the end as "or nothing".)"""
    infix = _rust_string_constant("crates/bridge/src/cutover/os/windows.rs", "LEFTOVER_INFIX")
    before, after = _released_archive_name()
    bundled = canonical_windows_bindir()
    rows = [(r.get("Directory"), r.get("Name"), r.get("On")) for r in _wix(package, "RemoveFile")]
    assert sorted(rows, key=str) == sorted(
        [
            *(("UPDATELEFTOVERDIR", f"{name}{infix}$(Major).*", "uninstall") for name in bundled),
            *(("UPDATESTAGINGDIR", name, "uninstall") for name in bundled),
            ("UPDATEPAYLOADDIR", f"{before}$(Major).*{after}", "uninstall"),
        ],
        key=str,
    )
    source = WXS_PATH.read_text(encoding="utf-8")
    assert '<?define Majors = "0;1;2;3;4;5;6;7;8;9"?>' in source
    assert set(re.findall(r"<\?foreach (.*?)\?>", source)) == {"Major in $(Majors)"}


def test_update_leftover_folders_are_the_ones_an_update_writes(package: ET.Element) -> None:
    """`UPDATELEFTOVERDIR` is `BINDIR` itself (Name `.`), under a name of its own so that an upgrade can redirect it.
    In it are the update code's two folders. A third one in that code fails this only if its name starts with
    `.update-`."""
    leftovers, parent = _directory(package, "UPDATELEFTOVERDIR")
    assert (leftovers.get("Name"), parent) == (".", "BINDIR")
    declared = {d.get("Id"): d.get("Name") for d in leftovers.findall("wix:Directory", NS)}
    assert set(declared) == {"UPDATESTAGINGDIR", "UPDATEPAYLOADDIR"}
    extract = "crates/bridge/src/cutover/extract.rs"
    assert declared["UPDATESTAGINGDIR"] == _rust_string_constant(extract, "STAGING_NAME")
    assert declared["UPDATEPAYLOADDIR"] == _rust_string_constant(extract, "PAYLOAD_NAME")
    named = re.findall(r'"(\.update-[^"]+)"', _rust_module_sources("crates/bridge/src/cutover"))
    assert set(declared.values()) == set(named)


def test_uninstall_deletes_each_folder_after_the_files_in_it(package: ET.Element) -> None:
    """Windows Installer deletes an emptied folder along with the last file it installed there. These folders empty later
    than that, so each needs a row. A row deletes only an empty folder, so it comes after every file row, and after
    the rows of the folders in it."""
    tags = {f"{{{NS['wix']}}}{tag}": tag for tag in ("RemoveFile", "RemoveFolder")}
    rows = [(tags[e.tag], e.get("Directory"), e.get("On")) for e in package.iter() if e.tag in tags]
    last_file = max((i for i, row in enumerate(rows) if row[0] == "RemoveFile"), default=-1)
    ours = [(i, row[1], row[2]) for i, row in enumerate(rows) if row[0] == "RemoveFolder" and row[1] is not None]
    assert [(directory, on) for _, directory, on in ours] == [
        ("UPDATESTAGINGDIR", "uninstall"),
        ("UPDATEPAYLOADDIR", "uninstall"),
        ("BINDIR", "uninstall"),
        ("INSTALLFOLDER", "uninstall"),
    ], ours
    assert all(i > last_file for i, _, _ in ours), rows


def test_an_upgrade_leaves_the_update_leftovers_alone(package: ET.Element) -> None:
    """An app started before an update still runs a leftover. An uninstall ends it first; an upgrade must not, so it
    must not delete its image either."""
    redirects = [
        (s.get("Id"), s.get("Value"), s.get("Condition"), s.get("Sequence")) for s in _wix(package, "SetDirectory")
    ]
    # A folder only an administrator can make, and nothing makes.
    nowhere = "[ProgramFiles64Folder]hole\\no-update-leftovers-on-an-upgrade\\"
    assert redirects == [("UPDATELEFTOVERDIR", nowhere, "UPGRADINGPRODUCTCODE", "execute")]


# Sticky-preference tests ==============================================================================================


def _find_registry_search_property(package: ET.Element, prop_id: str) -> ET.Element | None:
    """Return the <Property> if it contains a <RegistrySearch> child, else None."""
    for prop in package.iter(f"{{{NS['wix']}}}Property"):
        if prop.get("Id") != prop_id:
            continue
        if next(prop.iter(f"{{{NS['wix']}}}RegistrySearch"), None) is not None:
            return prop
    return None


def test_start_menu_registry_search_exists(package: ET.Element) -> None:
    """RegistrySearch reads the prior install's HKCU regkey to keep choices sticky."""
    prop = _find_registry_search_property(package, "HOLE_START_MENU_INSTALLED")
    assert prop is not None, "Property 'HOLE_START_MENU_INSTALLED' with <RegistrySearch> is required"
    search = next(prop.iter(f"{{{NS['wix']}}}RegistrySearch"))
    assert search.get("Root") == "HKCU", "Sticky-preference search must be HKCU (matches shortcut KeyPath)"
    assert search.get("Key") == "Software\\Hole"
    assert search.get("Name") == "Installed", (
        "Must search for the same regkey Name written by StartMenuShortcut's KeyPath"
    )


def test_desktop_registry_search_exists(package: ET.Element) -> None:
    prop = _find_registry_search_property(package, "HOLE_DESKTOP_INSTALLED")
    assert prop is not None, "Property 'HOLE_DESKTOP_INSTALLED' with <RegistrySearch> is required"
    search = next(prop.iter(f"{{{NS['wix']}}}RegistrySearch"))
    assert search.get("Root") == "HKCU"
    assert search.get("Key") == "Software\\Hole"
    assert search.get("Name") == "DesktopShortcutInstalled", (
        "Must search for the same regkey Name written by DesktopShortcut's KeyPath"
    )


def _find_set_property(package: ET.Element, prop_id: str) -> ET.Element | None:
    for sp in package.iter(f"{{{NS['wix']}}}SetProperty"):
        if sp.get("Id") == prop_id:
            return sp
    return None


def test_sticky_start_menu_setproperty(package: ET.Element) -> None:
    """On upgrade, if prior install LACKED Start Menu regkey, override default 1 to 0.

    Without this, an interactive install where the user unchecked Start Menu
    would silently re-enable it on the next auto-update (defaults apply).
    """
    sp = _find_set_property(package, "INSTALL_START_MENU")
    assert sp is not None, "<SetProperty Id='INSTALL_START_MENU'> is required to make the choice sticky on upgrade"
    assert sp.get("Value") == "0", (
        f"Sticky override must set value to '0' (preserve un-checked); got '{sp.get('Value')}'"
    )
    assert sp.get("After") == "AppSearch", (
        f"SetProperty must run After='AppSearch' so RegistrySearch results are populated; got After='{sp.get('After')}'"
    )
    condition = sp.get("Condition", "")
    assert "WIX_UPGRADE_DETECTED" in condition, (
        f"Condition must gate on WIX_UPGRADE_DETECTED so fresh installs keep defaults; got Condition='{condition}'"
    )
    assert "NOT HOLE_START_MENU_INSTALLED" in condition, (
        f"Condition must fire only when prior install lacked the regkey; got '{condition}'"
    )


def test_sticky_desktop_setproperty(package: ET.Element) -> None:
    """On upgrade, if prior install HAD Desktop regkey, override default 0 to 1.

    Without this, an interactive install where the user checked Desktop would
    silently lose its icon on the next auto-update (defaults apply, 0=off).
    """
    sp = _find_set_property(package, "INSTALL_DESKTOP_ICON")
    assert sp is not None, "<SetProperty Id='INSTALL_DESKTOP_ICON'> is required to make the choice sticky on upgrade"
    assert sp.get("Value") == "1", f"Sticky override must set value to '1' (preserve checked); got '{sp.get('Value')}'"
    assert sp.get("After") == "AppSearch"
    condition = sp.get("Condition", "")
    assert "WIX_UPGRADE_DETECTED" in condition
    assert "HOLE_DESKTOP_INSTALLED" in condition and "NOT HOLE_DESKTOP_INSTALLED" not in condition, (
        f"Condition must fire only when prior install HAD the regkey (positive check); got '{condition}'"
    )


# ShortcutsDlg structural tests ========================================================================================


def _find_dialog(package: ET.Element, dialog_id: str) -> ET.Element | None:
    for ui in package.iter(f"{{{NS['wix']}}}UI"):
        for dlg in ui.iter(f"{{{NS['wix']}}}Dialog"):
            if dlg.get("Id") == dialog_id:
                return dlg
    return None


def test_shortcutsdlg_has_three_pushbuttons(package: ET.Element) -> None:
    dlg = _find_dialog(package, "ShortcutsDlg")
    assert dlg is not None, "<Dialog Id='ShortcutsDlg'> is required"
    buttons = [c for c in dlg.iter(f"{{{NS['wix']}}}Control") if c.get("Type") == "PushButton"]
    button_ids = sorted(b.get("Id", "") for b in buttons)
    assert button_ids == ["Back", "Cancel", "Next"], (
        f"ShortcutsDlg must have exactly three PushButtons (Back, Cancel, Next); got {button_ids}"
    )


def test_shortcutsdlg_cancel_spawns_canceldlg(package: ET.Element) -> None:
    dlg = _find_dialog(package, "ShortcutsDlg")
    assert dlg is not None
    cancel = next(
        (c for c in dlg.iter(f"{{{NS['wix']}}}Control") if c.get("Id") == "Cancel"),
        None,
    )
    assert cancel is not None, "ShortcutsDlg must have a Control Id='Cancel'"
    publishes = list(cancel.iter(f"{{{NS['wix']}}}Publish"))
    spawn = [p for p in publishes if p.get("Event") == "SpawnDialog" and p.get("Value") == "CancelDlg"]
    assert len(spawn) == 1, (
        "ShortcutsDlg Cancel button must have child <Publish Event='SpawnDialog' Value='CancelDlg'> "
        f"(matches upstream WixUI dialogs); got {len(spawn)} matching Publish elements"
    )


def test_shortcutsdlg_has_two_checkboxes(package: ET.Element) -> None:
    dlg = _find_dialog(package, "ShortcutsDlg")
    assert dlg is not None
    checkboxes = {
        c.get("Property"): c.get("CheckBoxValue")
        for c in dlg.iter(f"{{{NS['wix']}}}Control")
        if c.get("Type") == "CheckBox"
    }
    assert checkboxes == {"INSTALL_START_MENU": "1", "INSTALL_DESKTOP_ICON": "1"}, (
        "ShortcutsDlg must have two CheckBox controls bound to INSTALL_START_MENU "
        f"and INSTALL_DESKTOP_ICON with CheckBoxValue='1'; got {checkboxes}"
    )


# UI Publish navigation tests ==========================================================================================


def _ui_publishes(package: ET.Element) -> list[ET.Element]:
    """Publishes at top-level of <UI> (not nested under Controls)."""
    result: list[ET.Element] = []
    for ui in package.iter(f"{{{NS['wix']}}}UI"):
        for child in ui:
            if child.tag == f"{{{NS['wix']}}}Publish":
                result.append(child)
    return result


def _find_publish(publishes: list[ET.Element], dialog: str, control: str, event: str, value: str) -> ET.Element | None:
    for p in publishes:
        if (
            p.get("Dialog") == dialog
            and p.get("Control") == control
            and p.get("Event") == event
            and p.get("Value") == value
        ):
            return p
    return None


def test_installdirdlg_next_publishes_to_shortcutsdlg(package: ET.Element) -> None:
    """Override of upstream WixUI_InstallDir's Order=4 NewDialog→VerifyReadyDlg.

    Our Order must be strictly greater than upstream's Order=4 so MSI processes
    our row after and our NewDialog wins.
    """
    pub = _find_publish(_ui_publishes(package), "InstallDirDlg", "Next", "NewDialog", "ShortcutsDlg")
    assert pub is not None, (
        "Missing <Publish Dialog='InstallDirDlg' Control='Next' Event='NewDialog' "
        "Value='ShortcutsDlg'> — required to inject ShortcutsDlg into the wizard"
    )
    order = int(pub.get("Order", "0"))
    assert order > 4, (
        f"InstallDirDlg.Next→ShortcutsDlg must use Order > 4 to beat upstream's "
        f"Order=4 NewDialog→VerifyReadyDlg; got Order={order}"
    )


def test_shortcutsdlg_back_publishes_to_installdirdlg(package: ET.Element) -> None:
    pub = _find_publish(_ui_publishes(package), "ShortcutsDlg", "Back", "NewDialog", "InstallDirDlg")
    assert pub is not None, "ShortcutsDlg Back must publish NewDialog→InstallDirDlg"


def test_shortcutsdlg_next_publishes_to_verifyreadydlg(package: ET.Element) -> None:
    pub = _find_publish(_ui_publishes(package), "ShortcutsDlg", "Next", "NewDialog", "VerifyReadyDlg")
    assert pub is not None, "ShortcutsDlg Next must publish NewDialog→VerifyReadyDlg"


def test_verifyreadydlg_back_publishes_to_shortcutsdlg(package: ET.Element) -> None:
    """Override of upstream WixUI_InstallDir's Order=1 NewDialog→InstallDirDlg (Condition='NOT Installed').

    Our Order must be strictly greater than 1 to win. The condition must match
    upstream so we only override the install path, not maintenance/patch flows.
    """
    pub = _find_publish(_ui_publishes(package), "VerifyReadyDlg", "Back", "NewDialog", "ShortcutsDlg")
    assert pub is not None, (
        "Missing <Publish Dialog='VerifyReadyDlg' Control='Back' Event='NewDialog' "
        "Value='ShortcutsDlg'> — needed for Back-button regression"
    )
    order = int(pub.get("Order", "0"))
    assert order > 1, (
        f"VerifyReadyDlg.Back→ShortcutsDlg must use Order > 1 to beat upstream's "
        f"Order=1 NewDialog→InstallDirDlg; got Order={order}"
    )
    condition = pub.get("Condition", "")
    assert "NOT Installed" in condition, (
        f"VerifyReadyDlg.Back→ShortcutsDlg must condition on 'NOT Installed' to avoid "
        f"intercepting maintenance/patch flows; got Condition='{condition}'"
    )


# Rationale comments ===================================================================================================

# Substrings that make a `netsh wfp` mention honest rather than a remedy.
_NETSH_IS_NOT_A_REMEDY = ("no delete verb", "cannot remove", "diagnostics-only")

# What a paragraph naming LEAVE_NETWORK_BLOCKED must say clears it: a reinstall alone does not, the
# reinstalled bridge has to release the cover.
_REMEDY_PARTS = ("reinstall", "release-covers")


def _wxs_comments() -> list[str]:
    return re.findall(r"<!--(.*?)-->", WXS_PATH.read_text(encoding="utf-8"), re.DOTALL)


def _paragraphs(comment: str) -> list[str]:
    """The blank-line-separated paragraphs of one comment.

    The scope the guards below run at, and the whole reason they bite. The
    release rationale is a SINGLE `<!-- ... -->` block covering four subjects,
    so a guard that searched the block was satisfied by a qualifier three
    paragraphs above the claim it was meant to qualify — see
    `test_the_guards_reject_the_wording_they_exist_to_delete`.
    """
    return [p for p in re.split(r"\n\s*\n", comment) if p.strip()]


def _netsh_claims_without_qualifier(comment: str) -> list[str]:
    """Paragraphs naming `netsh wfp` without saying, in that paragraph, that it removes nothing."""
    return [p for p in _paragraphs(comment) if "netsh wfp" in p and not any(q in p for q in _NETSH_IS_NOT_A_REMEDY)]


def _leave_network_blocked_claims_without_remedy(comment: str) -> list[str]:
    """Paragraphs naming LEAVE_NETWORK_BLOCKED without naming, in that paragraph, what clears it."""
    return [
        p
        for p in _paragraphs(comment)
        if "LEAVE_NETWORK_BLOCKED" in p and not all(part in p.lower() for part in _REMEDY_PARTS)
    ]


def test_wxs_comments_offer_no_remedy_that_does_not_exist() -> None:
    """The rationale a maintainer reads before touching Return='check' has to be true.

    `netsh wfp` is a diagnostics-only netsh context: capture, dump, help, set,
    show, and no delete verb. A comment that offers it as the way back from a
    stranded cover tells whoever is weighing "should this really block the
    uninstall?" that there is a safety net under LEAVE_NETWORK_BLOCKED. There is
    not. Source-side mirror of cutover_tests.rs's guard on the shipped
    operator message,
    `an_unproven_release_does_not_send_the_operator_to_a_command_that_cannot_help`.
    """
    for comment in _wxs_comments():
        unqualified = _netsh_claims_without_qualifier(comment)
        assert not unqualified, (
            f"a hole.wxs paragraph names `netsh wfp` without saying it removes nothing; "
            f"allowed qualifiers: {_NETSH_IS_NOT_A_REMEDY}\n---\n" + "\n---\n".join(p.strip() for p in unqualified)
        )


def test_leave_network_blocked_comment_names_the_only_way_back() -> None:
    """LEAVE_NETWORK_BLOCKED strands the block; the paragraph that names it must say what clears it.

    Removing a WFP filter takes an FWPM call and hole.exe is the only caller
    of one on the host, so the remedy is a reinstall followed by a release of
    the cover. Saying nothing, or "reinstall" alone, leaves the escape looking
    cheaper than it is.
    """
    assert any("LEAVE_NETWORK_BLOCKED" in c for c in _wxs_comments()), (
        "no hole.wxs comment explains LEAVE_NETWORK_BLOCKED"
    )
    for comment in _wxs_comments():
        silent = _leave_network_blocked_claims_without_remedy(comment)
        assert not silent, (
            "the LEAVE_NETWORK_BLOCKED rationale must name a reinstall and `release-covers` as the way back, "
            "in the paragraph that names the property\n---\n" + "\n---\n".join(p.strip() for p in silent)
        )


# The shape both guards above missed: a qualified, remedy-naming paragraph
# followed by one that claims neither. A guard scoped to the whole comment
# lets an earlier paragraph's qualifier or remedy silently answer for a later
# paragraph that names netsh/LEAVE_NETWORK_BLOCKED on its own.
_QUALIFIED_PARAGRAPH = """\
         `netsh wfp` is diagnostics-only — capture, dump, help, set, show, and
         no delete verb — and removing a WFP filter takes an FWPM call, whose
         only caller on the host is the hole.exe this uninstall is about to
         delete. A reinstall brings that caller back; it must then release the
         cover (`hole bridge release-covers`, or Unblock Network)."""

_UNQUALIFIED_LEAVE_NETWORK_BLOCKED_PARAGRAPH = """\
         LEAVE_NETWORK_BLOCKED is the escape from the escape: Return="check"
         means a release that can never succeed (BFE stopped, hole.exe
         quarantined) would otherwise make the product permanently
         unremovable. Documented in the maintainers docs as a last resort; it
         leaves the block in place, so `netsh wfp` is the only thing left
         after it."""


def test_the_guards_reject_the_wording_they_exist_to_delete() -> None:
    """Both guards, against the exact mutation a search of the whole comment block would miss.

    Not a fixture for its own sake: it is the only thing standing between the
    guards and a revert to comment scope, where the qualifier and the remedy
    in the first paragraph answer for every paragraph after it.
    """
    comment = _QUALIFIED_PARAGRAPH + "\n\n" + _UNQUALIFIED_LEAVE_NETWORK_BLOCKED_PARAGRAPH

    assert _netsh_claims_without_qualifier(comment) == [_UNQUALIFIED_LEAVE_NETWORK_BLOCKED_PARAGRAPH], (
        "a `netsh wfp` claim must be qualified where it is made; a qualifier in an earlier "
        "paragraph of the same comment does not answer for it"
    )
    assert _leave_network_blocked_claims_without_remedy(comment) == [_UNQUALIFIED_LEAVE_NETWORK_BLOCKED_PARAGRAPH], (
        "the LEAVE_NETWORK_BLOCKED remedy must be named where the property is named; 'reinstall' in "
        "an earlier paragraph of the same comment does not answer for it"
    )
