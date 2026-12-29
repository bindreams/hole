//! A release's update archive, as its file name describes it, and which of them an installed build takes.
//!
//! `SHA256SUMS` lists each archive by file name, so the signature that covers the list covers the version and the
//! platform in the name.

use std::fmt;
use std::str::FromStr;

use semver::Version;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::version::BuildVersion;

// PlatformKind ========================================================================================================

/// A platform Hole is released for. Its [`id`](Self::id) names it in the release assets and in the withdrawal list.
///
/// The release staging (`xtask_lib::asset::update_asset_suffix`) builds its own `<os>-<arch>.<extension>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlatformKind {
    WindowsAmd64,
    DarwinArm64,
    DarwinAmd64,
}

impl PlatformKind {
    pub const ALL: [Self; 3] = [Self::WindowsAmd64, Self::DarwinArm64, Self::DarwinAmd64];

    pub const fn id(self) -> &'static str {
        match self {
            Self::WindowsAmd64 => "windows-amd64",
            Self::DarwinArm64 => "darwin-arm64",
            Self::DarwinAmd64 => "darwin-amd64",
        }
    }

    /// The extension of the platform's update archive.
    pub const fn archive_extension(self) -> &'static str {
        match self {
            Self::WindowsAmd64 => "zip",
            Self::DarwinArm64 => "tar.gz",
            Self::DarwinAmd64 => "tar.gz",
        }
    }

    /// The platform's [`std::env::consts::OS`] and [`std::env::consts::ARCH`].
    const fn target(self) -> (&'static str, &'static str) {
        match self {
            Self::WindowsAmd64 => ("windows", "x86_64"),
            Self::DarwinArm64 => ("macos", "aarch64"),
            Self::DarwinAmd64 => ("macos", "x86_64"),
        }
    }

    /// The platform this build is for; `None` for one Hole is not released for.
    pub fn host() -> Option<Self> {
        let host = (std::env::consts::OS, std::env::consts::ARCH);
        Self::ALL.into_iter().find(|platform| platform.target() == host)
    }
}

impl fmt::Display for PlatformKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

// UpdateAsset =========================================================================================================

const PRODUCT: &str = "hole";

/// An update archive of Hole. It is read from the archive's file name, `hole-<version>-<platform id>.<extension>`, and
/// displays as that same name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateAsset {
    version: Version,
    platform: PlatformKind,
}

/// The name is not an update archive's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the file name is not that of an update archive of Hole")]
pub struct NotAnUpdateArchive;

impl UpdateAsset {
    pub fn version(&self) -> &Version {
        &self.version
    }

    pub fn platform(&self) -> PlatformKind {
        self.platform
    }

    /// The archive called `name`, if the build `installed` on `host` takes it: one for `host` with a newer version.
    pub fn installable(
        name: &str,
        installed: &BuildVersion,
        host: Option<PlatformKind>,
    ) -> Result<Self, UpdateRefusal> {
        let asset: Self = name.parse().map_err(|NotAnUpdateArchive| UpdateRefusal::NotAnArchive)?;
        if host != Some(asset.platform) {
            return Err(UpdateRefusal::OtherPlatform {
                asset: asset.platform,
                host,
            });
        }
        if !installed.is_updated_by(&asset.version) {
            return Err(UpdateRefusal::NotNewer {
                offered: asset.version,
                installed: installed.version().clone(),
            });
        }
        Ok(asset)
    }
}

impl FromStr for UpdateAsset {
    type Err = NotAnUpdateArchive;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        let rest = name
            .strip_prefix(PRODUCT)
            .and_then(|rest| rest.strip_prefix('-'))
            .ok_or(NotAnUpdateArchive)?;
        PlatformKind::ALL
            .into_iter()
            .find_map(|platform| {
                let version = rest.strip_suffix(&format!("-{platform}.{}", platform.archive_extension()))?;
                let version = Version::parse(version).ok()?;
                Some(Self { version, platform })
            })
            .ok_or(NotAnUpdateArchive)
    }
}

impl fmt::Display for UpdateAsset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { version, platform } = self;
        write!(f, "{PRODUCT}-{version}-{platform}.{}", platform.archive_extension())
    }
}

/// Why an installed build does not take an update archive.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "kebab-case")]
pub enum UpdateRefusal {
    #[error("{NotAnUpdateArchive}")]
    NotAnArchive,
    /// `host` is `None` on a platform Hole is not released for.
    #[error("the update is for another platform, {asset}")]
    OtherPlatform {
        asset: PlatformKind,
        host: Option<PlatformKind>,
    },
    #[error("the update's version, {offered}, is not newer than the installed {installed}")]
    NotNewer { offered: Version, installed: Version },
}

#[cfg(test)]
#[path = "update_asset_tests.rs"]
mod update_asset_tests;
