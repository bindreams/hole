//! A boot on macOS: the id the kernel gives each one, compared with the one a file in the state folder names.

use std::ffi::CStr;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;
use util::versioned_file::{Change, Loaded, Obsolete, Role, Schema, StoreError, VersionedFile, VersionedState};

use super::{BootId, BootSession, SystemStartup, ThisBoot, TimeAsleep};
use crate::own_folders::service::{self, ServiceFolders};
use crate::state_placement::SecretStatePlacement;

/// Filename under the bridge's state directory.
pub(crate) const STATE_FILE_NAME: &str = "bridge-boot.json";

/// The boot a bridge started in last.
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

/// Written at every first start: a file that cannot be read is moved aside, or the boot would stay unknown.
impl VersionedState for BootRecord {
    const FILE_NAME: &'static str = STATE_FILE_NAME;
    const ROLE: Role = Role::Decision;
}

util::assert_contiguous!(BootRecord);

/// The installed service's boot record.
pub struct ServiceBootSession {
    state_dir: PathBuf,
}

impl ServiceBootSession {
    /// In the state folder of this process's bridge, which holds its lock.
    pub fn in_folder(state_dir: &Path) -> Self {
        Self {
            state_dir: state_dir.to_path_buf(),
        }
    }
}

impl BootSession for ServiceBootSession {
    /// Nothing is sent: a shutdown ends every process.
    fn watch(&self, _startups: UnboundedSender<SystemStartup>, _ready: oneshot::Sender<()>) {}

    fn read(&self) -> ThisBoot {
        match current_boot() {
            Ok(current) => this_boot(&VersionedFile::new(&self.state_dir).observe().loaded, &current),
            Err(error) => {
                tracing::warn!(
                    error = &error as &dyn std::error::Error,
                    "the kernel does not tell which boot of the computer this is"
                );
                ThisBoot::Unknown
            }
        }
    }

    fn record(&self) -> io::Result<()> {
        let place = SecretStatePlacement::of_this_process(None);
        write(&self.state_dir, &place, &current_boot()?).map_err(io::Error::other)
    }

    /// This process lives through no start of the computer, so nothing is ordered by this.
    fn time_asleep(&self) -> TimeAsleep {
        TimeAsleep::default()
    }
}

/// Records this boot for the installed service, before its first start: an install is no start of the computer. The
/// folder is made, or repaired as that start would do it.
pub(crate) fn record_for_the_service(own: &ServiceFolders) -> io::Result<()> {
    let state =
        service::repair_state(own, &mut |repair| tracing::warn!("{}", repair.summary())).map_err(io::Error::other)?;
    let lock = service::lock_state(&state).map_err(io::Error::other)?;
    let place = SecretStatePlacement::in_folder(&lock, None);
    write(state.path(), &place, &current_boot()?).map_err(io::Error::other)
}

pub(crate) fn write(state_dir: &Path, place: &SecretStatePlacement, boot: &BootId) -> Result<(), StoreError> {
    let record = BootRecord {
        boot: boot.as_str().to_owned(),
    };
    VersionedFile::new(state_dir)
        .update(place, |_observed| (Change::Store(record), ()))
        .map(drop)
}

/// Which start this is. What keeps the record from being read is logged where it is read.
fn this_boot(recorded: &Loaded<BootRecord>, current: &BootId) -> ThisBoot {
    match recorded {
        Loaded::Absent => ThisBoot::FirstStart,
        Loaded::Current { value, .. } if value.boot == current.as_str() => ThisBoot::Restart,
        Loaded::Current { .. } => ThisBoot::FirstStart,
        Loaded::Obsolete { .. } => ThisBoot::Unknown,
        Loaded::Newer { .. } => ThisBoot::Unknown,
        Loaded::Corrupt { .. } => ThisBoot::Unknown,
        Loaded::Unreadable { .. } => ThisBoot::Unknown,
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
    Ok(BootId(id.to_str().map_err(io::Error::other)?.to_owned()))
}

#[cfg(test)]
#[path = "macos_tests.rs"]
mod macos_tests;
