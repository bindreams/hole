// Shared release version type for semver parsing and comparison.

use std::fmt;
use std::ops::Deref;

use thiserror::Error;

// Error ===============================================================================================================

#[derive(Debug, Error)]
pub enum VersionError {
    #[error("invalid semver: {0}")]
    Semver(#[from] semver::Error),
    #[error("{0}")]
    Custom(String),
}

// ReleaseVersion ======================================================================================================

/// A strict `MAJOR.MINOR.PATCH` version with no pre-release or build metadata.
///
/// Wraps [`semver::Version`] and enforces the invariant that `pre` and `build`
/// are both empty.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReleaseVersion(semver::Version);

impl ReleaseVersion {
    /// Parse a strict `MAJOR.MINOR.PATCH` version string.
    ///
    /// Accepts an optional `v` prefix (e.g. `"v1.2.3"` or `"1.2.3"`).
    /// Rejects pre-release suffixes and build metadata.
    pub fn parse(s: &str) -> Result<Self, VersionError> {
        let s = s.strip_prefix('v').unwrap_or(s);
        let v = semver::Version::parse(s)?;
        if !v.pre.is_empty() {
            return Err(VersionError::Custom(format!(
                "pre-release versions are not allowed: {v}"
            )));
        }
        if !v.build.is_empty() {
            return Err(VersionError::Custom(format!("build metadata is not allowed: {v}")));
        }
        Ok(Self(v))
    }

    /// The release whose number `version` carries.
    pub(crate) fn of(version: &semver::Version) -> Self {
        Self(semver::Version::new(version.major, version.minor, version.patch))
    }
}

impl Deref for ReleaseVersion {
    type Target = semver::Version;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Display for ReleaseVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0.major, self.0.minor, self.0.patch)
    }
}

// BuildVersion ========================================================================================================

/// The version stamped into a build: `MAJOR.MINOR.PATCH[-snapshot+git.HASH][.dirty]`, or `-dev+git.HASH` in place of
/// `-snapshot` before the first release.
///
/// A `.dirty` on a release's own commit is no semver and is left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildVersion(semver::Version);

impl BuildVersion {
    pub fn parse(s: &str) -> Result<Self, VersionError> {
        // After a build hash `.dirty` is build metadata; without one it follows the patch number.
        let version = match s.strip_suffix(".dirty") {
            Some(base) if !base.contains('+') => base,
            _ => s,
        };
        Ok(Self(semver::Version::parse(version)?))
    }

    pub fn version(&self) -> &semver::Version {
        &self.0
    }

    /// The release this build carries the number of.
    pub fn release(&self) -> ReleaseVersion {
        ReleaseVersion::of(&self.0)
    }

    /// Whether the build is ahead of the release it carries the number of.
    pub fn is_snapshot(&self) -> bool {
        self.0.pre.as_str() == "snapshot"
    }

    /// Whether `offered` is newer than this build, in semver precedence: the one rule for what may be offered and
    /// installed over it. A snapshot sorts before the release whose number it carries, although it is built after it.
    pub fn is_updated_by(&self, offered: &semver::Version) -> bool {
        offered.cmp_precedence(&self.0).is_gt()
    }
}

#[cfg(test)]
#[path = "version_tests.rs"]
mod version_tests;
