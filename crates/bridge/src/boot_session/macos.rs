//! A boot on macOS: the id the kernel gives each one, compared with the one a file in the state folder names.

use std::ffi::CStr;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;
use tun_engine::routing::state::BootId;
use util::dir::Dir;
use util::versioned_file::{Change, Loaded, Obsolete, Role, Schema, StoreError, VersionedFile, VersionedState};

use super::{log_unrecorded, BootSession, StartupChoice, StartupDecision, SystemStartup};
use crate::own_folders::service::{self, EnterStateOutcome, ServiceFolders};
use crate::state_placement::SecretStatePlacement;

/// Filename under the bridge's state directory.
pub(crate) const STATE_FILE_NAME: &str = "bridge-boot.json";

/// The boot whose startup choice was handled last.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BootRecord {
    boot: String,
}

impl Schema for BootRecord {
    const VERSION: u32 = 1;
    type Prev = Obsolete<0>;

    fn upgrade(prev: Obsolete<0>) -> Self {
        match prev {}
    }
}

/// A file that cannot be read is moved aside by the next record, or the choice would stay unknown.
impl VersionedState for BootRecord {
    const FILE_NAME: &'static str = STATE_FILE_NAME;
    const ROLE: Role = Role::Decision;
}

util::assert_contiguous!(BootRecord);

/// The installed service's boots.
pub struct ServiceBootSession {
    state_dir: PathBuf,
    /// Whether the person has given this process a command.
    commanded: AtomicBool,
}

impl ServiceBootSession {
    /// In the state folder of this process's bridge, which holds its lock.
    pub fn in_folder(state_dir: &Path) -> Self {
        Self {
            state_dir: state_dir.to_path_buf(),
            commanded: AtomicBool::new(false),
        }
    }
}

impl BootSession for ServiceBootSession {
    /// Nothing is sent: a shutdown ends every process.
    fn watch(&self, _startups: UnboundedSender<SystemStartup>, _ready: oneshot::Sender<()>) {}

    fn note_command(&self) {
        self.commanded.store(true, Ordering::SeqCst);
    }

    /// A process lives in one boot, and the kernel always tells which. So the command records the boot as handled, and no
    /// time: the file outlives the boot, and the time would mean nothing in the next one.
    fn record_command(&self) -> io::Result<()> {
        self.record(&current_boot()?)
    }

    fn decide(&self) -> StartupDecision<'_> {
        let current = current_boot()
            .inspect_err(|error| {
                tracing::warn!(
                    error = error as &dyn std::error::Error,
                    "the kernel does not tell which boot of the computer this is"
                );
            })
            .ok();
        let recorded = match &current {
            Some(current) => choice_in(&VersionedFile::new(&self.state_dir).observe().loaded, current),
            None => StartupChoice::Unknown,
        };
        let commanded = self.commanded.load(Ordering::SeqCst);
        let choice = match commanded {
            true => StartupChoice::Commanded,
            false => recorded,
        };
        StartupDecision::new(choice, move |applied| {
            let (Some(current), true) = (current, applied || commanded) else {
                return;
            };
            if let Err(error) = self.record(&current) {
                log_unrecorded(&error);
            }
        })
    }
}

impl ServiceBootSession {
    /// Records that the startup choice of this boot is handled.
    fn record(&self, boot: &BootId) -> io::Result<()> {
        let place = SecretStatePlacement::of_this_process(None);
        write(&self.state_dir, &place, boot).map_err(io::Error::other)
    }
}

/// What [`record_for_the_service`] came to.
pub(crate) enum RecordOutcome {
    Recorded,
    /// Another bridge runs in the service's state folder, this one, and nothing was recorded.
    ABridgeRuns(Dir),
}

/// Records this boot as handled for the installed service, before its first start: an install counts as a command. The
/// folder is made, or repaired as that start would do it.
pub(crate) fn record_for_the_service(own: &ServiceFolders) -> io::Result<RecordOutcome> {
    let mut log = |repair: service::Repair| tracing::warn!("{}", repair.summary());
    let lock = match service::enter_state_for_install(own, &mut log).map_err(io::Error::other)? {
        EnterStateOutcome::Locked(lock) => lock,
        EnterStateOutcome::InUse(folder) => return Ok(RecordOutcome::ABridgeRuns(folder)),
    };
    let place = SecretStatePlacement::in_folder(&lock, None);
    write(&own.state, &place, &current_boot()?).map_err(io::Error::other)?;
    Ok(RecordOutcome::Recorded)
}

pub(crate) fn write(state_dir: &Path, place: &SecretStatePlacement, boot: &BootId) -> Result<(), StoreError> {
    let record = BootRecord {
        boot: boot.as_str().to_owned(),
    };
    VersionedFile::new(state_dir)
        .update(place, |observed| match &observed.loaded {
            Loaded::Current { value, .. } if *value == record => (Change::Keep, ()),
            _ => (Change::Store(record), ()),
        })
        .map(drop)
}

/// What keeps the record from being read is logged where it is read.
fn choice_in(recorded: &Loaded<BootRecord>, current: &BootId) -> StartupChoice {
    match recorded {
        Loaded::Absent => StartupChoice::Due,
        Loaded::Current { value, .. } if value.boot == current.as_str() => StartupChoice::NotDue,
        Loaded::Current { .. } => StartupChoice::Due,
        Loaded::Obsolete { .. } => StartupChoice::Unknown,
        Loaded::Newer { .. } => StartupChoice::Unknown,
        Loaded::Corrupt { .. } => StartupChoice::Unknown,
        Loaded::Unreadable { .. } => StartupChoice::Unknown,
    }
}

/// The kernel's id of this boot. Setting the clock does not change it.
pub(crate) fn current_boot() -> io::Result<BootId> {
    // A UUID as text, with its NUL.
    let mut id = [0u8; 37];
    let mut size = id.len();
    // SAFETY: the name is NUL-terminated, and `id` is writable for the `size` bytes given.
    let status = unsafe {
        libc::sysctlbyname(
            c"kern.bootsessionuuid".as_ptr(),
            id.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    let id = CStr::from_bytes_until_nul(&id).map_err(io::Error::other)?;
    super::boot_id(id.to_str().map_err(io::Error::other)?)
}

#[cfg(test)]
#[path = "macos_tests.rs"]
mod macos_tests;
