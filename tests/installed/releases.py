"""A published release of Hole, for the cases that update from one."""

import hashlib
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]

# The last release in which each account's app kept the settings. It stays this one: later releases keep them as this
# Hole does.
SETTINGS_IN_THE_APP = "0.7.2"


def release_asset_url(version: str, file: str) -> str:
    """Where release `version` has `file`, its name without `hole-<version>-`."""
    return f"https://github.com/bindreams/hole/releases/download/releases%2Fhole%2Fv{version}/hole-{version}-{file}"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def released_asset(url: str, sha256: str) -> Path:
    """The file published at `url`, downloaded unless the cache has it with this SHA-256."""
    cached = REPO_ROOT / ".cache" / "installer-e2e" / url.rsplit("/", 1)[1]
    if cached.is_file() and _sha256(cached) == sha256:
        return cached
    cached.parent.mkdir(parents=True, exist_ok=True)
    partial = cached.with_name(f"{cached.name}.partial")
    # A runner can lose its network for a minute: in effect no cap on the retries, the CI step's limit is the bound.
    retry = ["--retry", "1000000", "--retry-delay", "5", "--retry-all-errors"]
    # Only a transfer that has failed is tried again, so one that has gone silent fails.
    silent = ["--connect-timeout", "60", "--speed-limit", "1", "--speed-time", "60"]
    subprocess.run(
        ["curl", "--silent", "--show-error", "--fail", "--location", *retry, *silent, "--output", str(partial), url],
        check=True,
    )
    if (found := _sha256(partial)) != sha256:
        partial.unlink()
        pytest.fail(f"{url} has the SHA-256 {found}, not the release's {sha256}", pytrace=False)
    partial.replace(cached)
    return cached
