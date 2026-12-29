use hole_common::version::BuildVersion;

/// The application version, computed at build time from git tags.
///
/// Format: `MAJOR.MINOR.PATCH[-snapshot+git.HASH][.dirty]`
pub const VERSION: &str = env!("HOLE_VERSION");

/// [`VERSION`] as the version updates are compared with. The build stamps it, so one that does not parse is a broken
/// build.
pub fn build_version() -> BuildVersion {
    BuildVersion::parse(VERSION).expect("the build stamps a version")
}

#[cfg(test)]
#[path = "version_tests.rs"]
mod version_tests;
