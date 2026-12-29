//! A release's update archive, as its file name describes it, and which of them an installed build takes.
//!
//! `SHA256SUMS` lists each archive by file name, so the signature that covers the list covers the version and the
//! platform in the name. The release names its archives through [`UpdateAsset`] too.

use std::fmt;
use std::str::FromStr;

use semver::Version;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::version::{BuildVersion, ReleaseVersion};

// PlatformKind ========================================================================================================

/// A platform Hole is released for. Its [`id`](Self::id) names it in the release assets and in the withdrawal list.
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

    /// The platform this build is for; `None` for one Hole is not released for.
    pub const HOST: Option<Self> = if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Some(Self::WindowsAmd64)
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some(Self::DarwinArm64)
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Some(Self::DarwinAmd64)
    } else {
        None
    };

    /// The platform whose [`id`](Self::id) is `id`.
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|platform| platform.id() == id)
    }

    /// How the name of the platform's update archive ends: `<id>.<extension>`.
    pub fn archive_suffix(self) -> String {
        let extension = match self {
            Self::WindowsAmd64 => "zip",
            Self::DarwinArm64 => "tar.gz",
            Self::DarwinAmd64 => "tar.gz",
        };
        format!("{}.{extension}", self.id())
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the file name is not that of an update archive of Hole")]
pub struct NotAnUpdateArchive;

impl UpdateAsset {
    pub fn new(version: Version, platform: PlatformKind) -> Self {
        Self { version, platform }
    }

    pub fn version(&self) -> &Version {
        &self.version
    }

    pub fn platform(&self) -> PlatformKind {
        self.platform
    }

    /// The release whose number the archive carries.
    pub fn release(&self) -> ReleaseVersion {
        ReleaseVersion::of(&self.version)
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
                let version = rest.strip_suffix(&format!("-{}", platform.archive_suffix()))?;
                Some(Self::new(Version::parse(version).ok()?, platform))
            })
            .ok_or(NotAnUpdateArchive)
    }
}

impl fmt::Display for UpdateAsset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { version, platform } = self;
        write!(f, "{PRODUCT}-{version}-{}", platform.archive_suffix())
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
