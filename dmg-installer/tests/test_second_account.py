"""A second account, not an administrator, is admitted to the bridge another account installed, and connects.

The account is made for the case (`sysadminctl -addUser`) and deleted at the end. Its `hole` runs as itself with the
groups a login would give it (`sudo -u`). The bridge first refuses it: it is not in `hole`. Then an administrator runs
`hole bridge grant-access` for it, which is what the app's Permission Required dialog runs through osascript, and the
account connects with no restart of the bridge.
"""

import secrets
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest
from connect_journey import connect_and_fetch, ss_server, target  # noqa: F401 (fixtures)
from macos_install import Account, Bridge, is_member, record
from macos_install import bridge  # noqa: F401 (fixture)

from dmg_installer.installed_bridge import GROUP, bridge_log, describe, sudo

pytestmark = pytest.mark.install_e2e

# The account the case makes. A runner has none by this name; the fixture refuses one that exists.
SECOND_ACCOUNT = "hole_e2e_second"


def account_exists(name: str) -> bool:
    return subprocess.run(["id", name], capture_output=True).returncode == 0


@pytest.fixture
def second_account(bridge: Bridge) -> Iterator[Account]:
    if account_exists(SECOND_ACCOUNT):
        pytest.fail(f"refusing to reuse the account {SECOND_ACCOUNT}, which this run did not make", pytrace=False)
    # Without `-admin`, a standard account.
    made = sudo("sysadminctl", "-addUser", SECOND_ACCOUNT, "-password", secrets.token_urlsafe(16))
    try:
        if not account_exists(SECOND_ACCOUNT):
            pytest.fail(f"`sysadminctl -addUser {SECOND_ACCOUNT}` made no account: {describe(made)}", pytrace=False)
        home = sudo("createhomedir", "-c", "-u", SECOND_ACCOUNT)
        if home.returncode != 0:
            pytest.fail(f"`createhomedir` for {SECOND_ACCOUNT} failed: {describe(home)}", pytrace=False)
        yield Account(SECOND_ACCOUNT, bridge.hole)
    finally:
        deleted = sudo("sysadminctl", "-deleteUser", SECOND_ACCOUNT)
        if account_exists(SECOND_ACCOUNT):
            print(f"the account {SECOND_ACCOUNT} is still there after its deletion: {describe(deleted)}")


@pytest.mark.journey(
    "second-account-admitted",
    differs="An administrator's `sudo` with `SUDO_USER` naming the account runs `hole bridge grant-access`, where the "
    "account's own Permission Required dialog runs it through osascript; connects in SOCKS-only mode, without a plugin, "
    "with `hole proxy start` (bindreams/hole#1210, bindreams/hole#1384)",
)
@pytest.mark.parametrize("ss_server", ["none"], indirect=True)
def test_a_second_account_is_admitted_and_connects(
    second_account: Account, ss_server: dict, target: tuple[int, str], shared_folder: Path
) -> None:
    print(record("id", SECOND_ACCOUNT))
    assert not is_member(SECOND_ACCOUNT, "admin"), f"{SECOND_ACCOUNT} is an administrator, not the person of the case"
    assert not is_member(SECOND_ACCOUNT, GROUP), (
        f"{SECOND_ACCOUNT} is a member of `{GROUP}` before anyone admitted it, so the case cannot show what admits it"
    )
    refused = second_account.run("proxy", "stop")
    assert refused.returncode != 0 and "permission denied" in refused.stderr.lower(), (
        f"`hole proxy stop` by {SECOND_ACCOUNT}, outside `{GROUP}`, was not refused, so the case cannot show that "
        f"`grant-access` is what admits it: {describe(refused)}\n=== bridge log ===\n{bridge_log()}"
    )

    # `env` after `sudo`, which sets `SUDO_USER` to the user who ran it.
    granted = sudo("env", f"SUDO_USER={SECOND_ACCOUNT}", str(second_account.hole), "bridge", "grant-access")
    assert granted.returncode == 0, second_account.report(
        "the administrator's `hole bridge grant-access` failed", granted
    )
    assert is_member(SECOND_ACCOUNT, GROUP), second_account.report(
        f"`hole bridge grant-access` exited 0 and {SECOND_ACCOUNT} is not a member of `{GROUP}`", granted
    )

    connect_and_fetch(second_account, ss_server, None, target, shared_folder)
