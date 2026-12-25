//! The group the bridge runs as. On macOS the kill switch tells Hole's own sockets from the rest of the machine's by
//! their user and group, so the bridge takes the `hole` group, and the plugins it starts inherit it.
//!
//! The bridge takes the group itself, and not through a `GroupName` in its launchd job: an app updated in place keeps
//! the job of the version that was installed.

use std::io;

use tracing::{info, warn};

use crate::group::GROUP_NAME;

/// What came of [`take`].
#[derive(Debug)]
pub enum OwnGroup {
    /// This system's kill switch names Hole's programs by their files, so there is no group to take.
    Unneeded,
    /// This process runs as the `hole` group, whose id this is.
    Taken(u32),
    /// Only root may change its group. A bridge run without it changes no firewall rules either.
    NotRoot,
    /// There is no `hole` group.
    Missing,
    /// The group could not be looked up, or macOS refused the change.
    Failed(io::Error),
}

impl OwnGroup {
    /// The group's id, when this process runs as it.
    pub fn gid(&self) -> Option<u32> {
        match self {
            OwnGroup::Unneeded => None,
            OwnGroup::Taken(gid) => Some(*gid),
            OwnGroup::NotRoot => None,
            OwnGroup::Missing => None,
            OwnGroup::Failed(_) => None,
        }
    }

    /// Say once what came of it. Apart from [`take`], which runs before there is a log.
    pub fn log(&self) {
        const EFFECT: &str = "while the kill switch blocks, Hole itself reaches only its server";
        match self {
            OwnGroup::Unneeded => {}
            OwnGroup::Taken(gid) => info!(gid, "running as the `{GROUP_NAME}` group"),
            OwnGroup::NotRoot => warn!("not running as root, so not as the `{GROUP_NAME}` group: {EFFECT}"),
            OwnGroup::Missing => warn!("there is no `{GROUP_NAME}` group to run as: {EFFECT}"),
            OwnGroup::Failed(e) => warn!(
                error = e as &dyn std::error::Error,
                "could not run as the `{GROUP_NAME}` group: {EFFECT}"
            ),
        }
    }
}

/// Make this process run as the `hole` group. Call once, before the process starts a thread or a child, and hand the
/// answer on: the group's id is never looked up again for the kill switch.
pub fn take() -> OwnGroup {
    os::take()
}

#[cfg(target_os = "macos")]
mod os {
    use super::*;

    pub(super) fn take() -> OwnGroup {
        // SAFETY: takes no pointer and cannot fail.
        let is_root = unsafe { libc::geteuid() } == 0;
        take_with(is_root, || crate::group::group_gid(GROUP_NAME), set_group)
    }

    /// As root, `setgid(2)` sets the real, the effective and the saved group. `setegid(2)` would leave the real one, and
    /// a shell drops an effective group that differs from its real one.
    pub(super) fn set_group(gid: u32) -> io::Result<()> {
        // SAFETY: takes no pointer.
        match unsafe { libc::setgid(gid) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

#[cfg(target_os = "windows")]
mod os {
    use super::*;

    pub(super) fn take() -> OwnGroup {
        OwnGroup::Unneeded
    }
}

#[cfg(any(target_os = "macos", test))]
fn take_with(
    is_root: bool,
    look_up: impl FnOnce() -> io::Result<Option<u32>>,
    set: impl FnOnce(u32) -> io::Result<()>,
) -> OwnGroup {
    if !is_root {
        return OwnGroup::NotRoot;
    }
    let gid = match look_up() {
        Ok(Some(gid)) => gid,
        Ok(None) => return OwnGroup::Missing,
        Err(e) => return OwnGroup::Failed(e),
    };
    match set(gid) {
        Ok(()) => OwnGroup::Taken(gid),
        Err(e) => OwnGroup::Failed(e),
    }
}

#[cfg(test)]
#[path = "own_group_tests.rs"]
pub(crate) mod own_group_tests;
