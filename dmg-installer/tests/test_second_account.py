"""A second account on a Mac where another one installed the bridge: refused while it is outside the `hole` group,
admitted once it is in.

Each case makes its own account, a standard one (`sysadminctl -addUser`), and deletes it at the end. Its `hole` runs as
itself with the groups a login would give it (`sudo -u`). The app's Permission Required dialog offers such an account
two ways, both through osascript's password prompt: No sends one request through the elevated helper, and Yes runs
`hole bridge grant-access`.
"""

import secrets
import subprocess
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from connect_journey import connect_and_fetch, report_teardown_failure
from connect_journey import ss_server, target  # noqa: F401 (fixtures)
from macos_install import Bridge, User, UserTempFiles, is_member, root
from macos_install import bridge  # noqa: F401 (fixture)
from macos_report import record
from service_journeys import elevated_helper_journey

from dmg_installer.installed_bridge import GROUP, describe, sudo

pytestmark = pytest.mark.install_e2e


def account_exists(name: str) -> bool:
    """Whether the local directory node has the account. Not `id`, for the reason of `installed_bridge.group_exists`."""
    listed = subprocess.run(["dscl", ".", "-list", "/Users"], capture_output=True, text=True)
    accounts = {line.strip() for line in listed.stdout.splitlines()}
    assert "root" in accounts, f"`dscl . -list /Users` listed no root: {describe(listed)}"
    return name in accounts


@pytest.fixture
def second_account(bridge: Bridge) -> Iterator[str]:
    """The name of a new account outside `hole`."""
    # A new name each time: the `hole` group may keep a deleted account's.
    name = f"hole_e2e_{uuid.uuid4().hex[:8]}"
    made = sudo("sysadminctl", "-addUser", name, "-password", secrets.token_urlsafe(16))
    ok = False
    try:
        assert account_exists(name), f"`sysadminctl -addUser {name}` made no account: {describe(made)}"
        home = sudo("createhomedir", "-c", "-u", name)
        assert home.returncode == 0, f"`createhomedir` for {name} failed: {describe(home)}"
        print(record("id", name))
        assert not is_member(name, "admin"), f"{name} is an administrator, not the person of the case"
        assert not is_member(name, GROUP), f"{name} is in `{GROUP}` before anyone admitted it"
        yield name
        ok = True
    finally:
        deleted = sudo("sysadminctl", "-deleteUser", name)
        if account_exists(name):
            report_teardown_failure(
                f"the account {name} is still there after its deletion: {describe(deleted)}", primary_ok=ok
            )


@pytest.fixture
def outsider(bridge: Bridge, second_account: str) -> User:
    user = User(bridge.root.hole, second_account, ("sudo", "-n", "-u", second_account, "-H"))
    refused = user.run("proxy", "stop")
    assert refused.returncode != 0 and "permission denied" in refused.stderr.lower(), user.report(
        f"`hole proxy stop` from outside `{GROUP}` was not refused, so the case cannot show what admits the account",
        refused,
    )
    return user


def test_an_account_outside_the_group_changes_the_settings_through_the_elevated_helper(
    bridge: Bridge, outsider: User, second_account: str
) -> None:
    elevated_helper_journey(
        outsider.app(bridge.folder),
        UserTempFiles(outsider),
        root(bridge.root.hole, for_account=second_account).app(bridge.folder),
    )


@pytest.mark.journey(
    "second-account-admitted",
    differs="An administrator's `sudo` with `SUDO_USER` naming the account runs `hole bridge grant-access`, where the "
    "account's own Permission Required dialog runs it through osascript and Hole finds the account by itself: that it "
    "finds this one is unverified, as a runner cannot make a second account the console's; connects in SOCKS-only mode, without a plugin, "
    "with `hole proxy start` (bindreams/hole#1210, bindreams/hole#1384)",
)
@pytest.mark.parametrize("ss_server", ["none"], indirect=True)
def test_a_second_account_is_admitted_and_connects(
    bridge: Bridge, outsider: User, second_account: str, ss_server: dict, target: tuple[int, str], shared_folder: Path
) -> None:
    """With no restart of the bridge."""
    helper = root(bridge.root.hole, for_account=second_account)
    granted = helper.run("bridge", "grant-access")
    assert granted.returncode == 0, helper.report("`hole bridge grant-access` failed", granted)
    assert is_member(second_account, GROUP), helper.report(
        f"`hole bridge grant-access` exited 0 and {second_account} is not a member of `{GROUP}`", granted
    )

    connect_and_fetch(outsider, ss_server, None, target, shared_folder)
