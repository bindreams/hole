//! The group the bridge runs as. On macOS the kill switch tells Hole's own sockets from the rest of the machine's by
//! their user and group, so the bridge takes the `hole` group, and the plugins it starts inherit it.
//!
//! The bridge takes the group itself, and not through a `GroupName` in its launchd job: an app updated in place keeps
//! the job of the version that was installed.

use std::io;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, MutexGuard, Once, PoisonError};

use tracing::{info, warn};
use tun_engine::routing::failclosed::OwnPrograms;

use crate::group::GROUP_NAME;
use crate::proxy::{BridgeExe, PluginSource};

/// This process's place in the `hole` group; clones share it. The group may be made while the bridge runs
/// (`hole bridge grant-access`), so a bridge without it [looks again](Self::look_again) before it changes the firewall
/// rules.
#[derive(Clone)]
pub struct OwnGroup(Arc<Inner>);

struct Inner {
    take: Box<dyn Fn() -> TakeOutcome + Send + Sync>,
    /// Held during a try, so tries come one after another: `outcome` then says what the process runs as.
    trying: Mutex<()>,
    /// What came of the last try. Never locked during one: who holds the cover lock reads it.
    outcome: Mutex<TakeOutcome>,
    /// Done once the log says that what galoshes unpacks has no place to be named by, which holds for as long as the
    /// bridge runs.
    #[allow(dead_code)] // only Windows names programs by their files
    no_place_for_the_unpacked: Once,
}

impl OwnGroup {
    /// Make this process run as the `hole` group. Call once, before the process starts a plugin, which inherits the
    /// group.
    pub fn take() -> Self {
        Self::taken_by(os::take)
    }

    fn taken_by(take: impl Fn() -> TakeOutcome + Send + Sync + 'static) -> Self {
        Self(Arc::new(Inner {
            trying: Mutex::new(()),
            outcome: Mutex::new(take()),
            no_place_for_the_unpacked: Once::new(),
            take: Box::new(take),
        }))
    }

    /// The place of a process that takes no group.
    pub fn unneeded() -> Self {
        Self::taken_by(|| TakeOutcome::Unneeded)
    }

    /// Hole's own programs, as this system's kill switch names them: the bridge, every plugin of `plugins`, and what a
    /// plugin unpacks and runs. They are the same whichever plugin a server uses, so a block that stands lets the next
    /// connect out too. `None`: this process has nothing to name them by.
    pub fn own_programs(&self, plugins: &PluginSource) -> Option<OwnPrograms> {
        os::own_programs(self, &BridgeExe::Running, plugins)
    }

    /// Tries to take the group if this process does not run as it. It starts a program to look the group up, so call it
    /// where nothing waits: not under the cover lock, and not with routes in that have no cover yet.
    ///
    /// On macOS `setgid(2)` changes the whole process, whatever threads run. A child or a socket made before the change
    /// keeps the group it has.
    pub fn look_again(&self) {
        let _one_at_a_time = self.0.trying.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.outcome().may_change() {
            return;
        }
        let again = (self.0.take)();
        let mut outcome = self.outcome();
        // Nothing new to say about a group that is still not there.
        if !matches!((&*outcome, &again), (TakeOutcome::Missing, TakeOutcome::Missing)) {
            again.log();
        }
        *outcome = again;
    }

    /// The id of the `hole` group, if this process runs as it, as of the last try. Looks nothing up.
    #[allow(dead_code)] // only macOS names programs by the group
    fn gid(&self) -> Option<NonZeroU32> {
        self.outcome().gid()
    }

    fn outcome(&self) -> MutexGuard<'_, TakeOutcome> {
        self.0.outcome.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Say what came of [`OwnGroup::take`], which runs before there is a log.
    pub fn log(&self) {
        self.outcome().log();
    }
}

/// What came of one try to take the group.
#[derive(Debug)]
#[allow(dead_code)] // each system makes only some of these
enum TakeOutcome {
    /// This system's kill switch names Hole's programs by their files, so there is no group to take.
    Unneeded,
    /// This process runs as the `hole` group, whose id this is.
    Taken(NonZeroU32),
    /// Only root may change its group. A bridge run without it changes no firewall rules either.
    NotRoot,
    /// There is no `hole` group.
    Missing,
    /// The group could not be looked up, or macOS refused the change.
    Failed(io::Error),
}

impl TakeOutcome {
    /// The group's id, when this process runs as it.
    fn gid(&self) -> Option<NonZeroU32> {
        match self {
            TakeOutcome::Unneeded => None,
            TakeOutcome::Taken(gid) => Some(*gid),
            TakeOutcome::NotRoot => None,
            TakeOutcome::Missing => None,
            TakeOutcome::Failed(_) => None,
        }
    }

    /// Whether another try can come out differently.
    fn may_change(&self) -> bool {
        match self {
            TakeOutcome::Unneeded => false,
            TakeOutcome::Taken(_) => false,
            TakeOutcome::NotRoot => false,
            TakeOutcome::Missing => true,
            TakeOutcome::Failed(_) => true,
        }
    }

    fn log(&self) {
        const EFFECT: &str = "while the kill switch blocks, Hole itself reaches only the server the block names";
        match self {
            TakeOutcome::Unneeded => {}
            TakeOutcome::Taken(gid) => info!(gid, "running as the `{GROUP_NAME}` group"),
            TakeOutcome::NotRoot => warn!("not running as root, so not as the `{GROUP_NAME}` group: {EFFECT}"),
            TakeOutcome::Missing => warn!("there is no `{GROUP_NAME}` group to run as: {EFFECT}"),
            TakeOutcome::Failed(e) => warn!(
                error = e as &dyn std::error::Error,
                "could not run as the `{GROUP_NAME}` group: {EFFECT}"
            ),
        }
    }
}

#[cfg(target_os = "macos")]
mod os {
    use super::*;

    pub(super) fn take() -> TakeOutcome {
        // SAFETY: takes no pointer and cannot fail.
        let is_root = unsafe { libc::geteuid() } == 0;
        take_with(is_root, || crate::group::group_gid(GROUP_NAME), set_group)
    }

    /// The plugins inherit the group, and so does what they start.
    pub(super) fn own_programs(own: &OwnGroup, _bridge: &BridgeExe, _plugins: &PluginSource) -> Option<OwnPrograms> {
        own.gid().map(OwnPrograms::of_group)
    }

    /// As root, `setgid(2)` sets the real, the effective and the saved group. `setegid(2)` would leave the real one, and
    /// a shell drops an effective group that differs from its real one.
    pub(super) fn set_group(gid: NonZeroU32) -> io::Result<()> {
        // SAFETY: takes no pointer.
        match unsafe { libc::setgid(gid.get()) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

#[cfg(target_os = "windows")]
pub(crate) mod os {
    use std::path::{Path, PathBuf};

    use util::dir::{Dir, OpenFile};
    use util::unpacked_ex_ray;

    use super::*;
    use crate::own_folders::others_can_change;
    use crate::proxy::plugin_source::real_file;

    pub(super) fn take() -> TakeOutcome {
        TakeOutcome::Unneeded
    }

    /// By path, so the permit survives a cutover's rename. What cannot be named is left out: the server's address has a
    /// permit of its own.
    pub(super) fn own_programs(own: &OwnGroup, bridge: &BridgeExe, plugins: &PluginSource) -> Option<OwnPrograms> {
        let mut files = Vec::new();
        match bridge.file() {
            Ok(exe) => files.push(exe),
            Err(e) => warn!(
                error = &e as &dyn std::error::Error,
                "the kill switch cannot let this bridge out by its file"
            ),
        }
        match plugins.plugin_files() {
            Ok(plugins) => files.extend(plugins.into_iter().map(real_file)),
            Err(e) => warn!(
                error = &e as &dyn std::error::Error,
                "the kill switch cannot let Hole's plugins out by their files"
            ),
        }
        const EFFECT: &str =
            "so the kill switch does not let it out, and galoshes with ECH cannot connect while it blocks";
        match plugins.runtime_dir().map(checked_ex_ray) {
            Some(Ok(Some(ex_ray))) => files.push(ex_ray),
            Some(Ok(None)) => warn!("another account can change the program that galoshes unpacks, {EFFECT}"),
            Some(Err(e)) => warn!(
                error = &e as &dyn std::error::Error,
                "the program that galoshes unpacks could not be checked, {EFFECT}"
            ),
            None => own.0.no_place_for_the_unpacked.call_once(|| {
                warn!("this bridge has no folder of its own for the program that galoshes unpacks, {EFFECT}");
            }),
        }
        Some(OwnPrograms::of_files(files))
    }

    /// The file of the ex-ray that galoshes unpacks into `runtime_dir`, which need not be there yet. `None` if another
    /// account can change it or its folder. A missing folder is made: the kill switch knows a missing file by its folder.
    pub(crate) fn checked_ex_ray(runtime_dir: &Path) -> io::Result<Option<PathBuf>> {
        let path = runtime_dir.join(unpacked_ex_ray::FOLDER);
        let folder = Dir::open(&path, true, None)?;
        let open_to_others = others_can_change(folder.file())?
            || match folder.open_file(unpacked_ex_ray::FILE.as_ref(), OpenFile::Read) {
                Ok(file) => others_can_change(&file)?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => false,
                Err(e) => return Err(e),
            };
        Ok((!open_to_others).then(|| path.join(unpacked_ex_ray::FILE)))
    }
}

#[cfg(any(target_os = "macos", test))]
fn take_with(
    is_root: bool,
    look_up: impl FnOnce() -> io::Result<Option<u32>>,
    set: impl FnOnce(NonZeroU32) -> io::Result<()>,
) -> TakeOutcome {
    if !is_root {
        return TakeOutcome::NotRoot;
    }
    let gid = match look_up() {
        Ok(Some(gid)) => match NonZeroU32::try_from(gid) {
            Ok(gid) => gid,
            Err(e) => return TakeOutcome::Failed(io::Error::new(io::ErrorKind::InvalidData, e)),
        },
        Ok(None) => return TakeOutcome::Missing,
        Err(e) => return TakeOutcome::Failed(e),
    };
    match set(gid) {
        Ok(()) => TakeOutcome::Taken(gid),
        Err(e) => TakeOutcome::Failed(e),
    }
}

#[cfg(test)]
#[path = "own_group_tests.rs"]
pub(crate) mod own_group_tests;
