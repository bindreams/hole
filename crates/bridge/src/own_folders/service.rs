//! The folders of the installed service, checked and repaired at every start of the service, by the install, and by the
//! commands that release the covers. By the same take as [`super::prepare`], with the rules of
//! [`FolderKind::ServiceState`] and [`FolderKind::ServiceRoot`].

use super::*;
use hole_common::protocol::FolderRepair;

use crate::cutover::service_state_dir;

/// What was repaired.
#[derive(Debug, PartialEq, Eq)]
pub enum Repair {
    /// There was a link at the folder's name. It was removed; what it led to was not touched.
    LinkRemoved(FolderKind),
    Taken(FolderKind, Taken),
}

/// Why a folder could not be repaired. The text names no path and no account: every account can read the service's log.
#[derive(Debug, thiserror::Error)]
#[error("{}", self.text())]
pub struct RepairError {
    pub folder: FolderKind,
    pub reason: Reason,
}

/// What to do while a bridge, or another take, is in a folder that is to be taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Busy {
    Wait,
    Refuse,
}

/// How the folder is called in a text for a person.
fn called(folder: FolderKind) -> &'static str {
    match folder {
        FolderKind::State => "the state folder",
        FolderKind::Logs => "the log folder",
        FolderKind::ServiceState => "the service's state folder",
        FolderKind::ServiceRoot => "the service's folder",
    }
}

impl Repair {
    /// What to log. Like the text of a [`RepairError`], it names no path and no account.
    pub fn summary(&self) -> String {
        match self {
            Repair::LinkRemoved(folder) => format!(
                "There was a link in the place of {}. The link was removed, and what it led to was left as it is.",
                called(*folder)
            ),
            Repair::Taken(folder, taken) => format!(
                "The permissions of {} were not those Hole uses. They were repaired.{}",
                called(*folder),
                taken.changes()
            ),
        }
    }
}

/// What `Status` says of `repairs`.
pub(crate) fn to_report(repairs: &[Repair]) -> FolderRepair {
    let mut report = FolderRepair::None;
    for repair in repairs {
        match repair {
            // Says the most: the settings may be gone.
            Repair::LinkRemoved(_) => return FolderRepair::LinkRemoved,
            Repair::Taken(..) => report = FolderRepair::Permissions,
        }
    }
    report
}

fn log(repairs: &[Repair]) {
    for repair in repairs {
        tracing::warn!("{}", repair.summary());
    }
}

impl RepairError {
    /// Whether a bridge runs in the folder.
    pub fn is_in_use(&self) -> bool {
        matches!(self.reason, Reason::InUse(_))
    }

    /// The system's error of the step that failed.
    pub fn os_error(&self) -> Option<i32> {
        util::error::raw_os_error(&self.reason)
    }

    fn text(&self) -> String {
        let folder = called(self.folder);
        match &self.reason {
            Reason::Refused { unusable, .. } => match unusable.first() {
                Some(found) => format!(
                    "cannot use {folder}: {}",
                    crate::unsafe_folders::list_causes(&found.causes)
                ),
                None => format!(
                    "the permissions of {folder} are not those Hole uses, and with `--no-chown-dirs` they are not \
                     repaired"
                ),
            },
            Reason::InUse(_) => format!("a bridge is running in {folder}"),
            Reason::NotTaken { path, error } => {
                let what = match path.file_name() {
                    Some(name) if is_own_name(name) => format!("{} in {folder}", name.to_string_lossy()),
                    _ => folder.to_owned(),
                };
                let what_to_do = match is_held_open(error) {
                    true => ". Another program has it open: end that program, or restart the computer",
                    false => "",
                };
                format!("could not repair {what}: {error}{what_to_do}")
            }
            Reason::StillWrong(_) => format!("the permissions of {folder} are still not those Hole uses"),
            Reason::Unreadable { error, .. } => {
                format!("could not read who owns {folder} and who has access to it: {error}")
            }
            Reason::Privileges(error) => format!("could not enable the privileges to check {folder}: {error}"),
        }
    }
}

/// Whether `name` is one of a file of Hole's.
fn is_own_name(name: &OsStr) -> bool {
    let kind = FolderKind::ServiceState;
    name == LOCK_FILE_NAME || files::fixed(kind).any(|(own, _)| name == own) || files::numbered(kind, name).is_some()
}

/// Whether another program has the file open in a way that keeps it from being renamed.
#[cfg(windows)]
fn is_held_open(error: &io::Error) -> bool {
    let sharing_violation = ::windows::Win32::Foundation::ERROR_SHARING_VIOLATION.0 as i32;
    util::error::raw_os_error(error) == Some(sharing_violation)
}

/// Whether another program has the file open in a way that keeps it from being renamed. No program can.
#[cfg(not(windows))]
fn is_held_open(_error: &io::Error) -> bool {
    false
}

// What the callers call ===============================================================================================

/// The folders at a start of the service. The state folder is repaired after the folder it is in: the log and, on Windows,
/// the socket are in that one, and are opened in between.
#[derive(Debug)]
pub struct AtStart {
    chown: bool,
    root: Result<Vec<Repair>, RepairError>,
}

impl AtStart {
    /// Repairs the folder the installed service's state folder is in, before anything in it is used. Any other state
    /// folder is in a folder that is not Hole's, and nothing is done.
    pub fn repair_root(state_dir: &Path, chown: bool) -> AtStart {
        let root = match root_of(state_dir) {
            Some(root) => settle_root(root, chown),
            None => Ok(Vec::new()),
        };
        AtStart { chown, root }
    }

    /// Whether the log may be opened in `log_dir`: not in a folder that could not be repaired.
    pub fn may_log_in(&self, log_dir: &Path) -> bool {
        self.root.is_ok()
            || !service_state_dir()
                .parent()
                .is_some_and(|root| log_dir.starts_with(root))
    }

    /// Logs what was repaired, once the log is open.
    pub fn log(&self) {
        if let Ok(repairs) = &self.root {
            log(repairs);
        }
    }

    /// Why the service cannot start, if [`Self::repair_root`] failed.
    pub(crate) fn root_repaired(self) -> Result<RootRepaired, RepairError> {
        Ok(RootRepaired {
            chown: self.chown,
            repairs: self.root?,
        })
    }
}

/// An [`AtStart`] whose first folder is right.
pub(crate) struct RootRepaired {
    chown: bool,
    repairs: Vec<Repair>,
}

impl RootRepaired {
    /// Repairs the state folder, then takes the lock in it that a bridge holds while it runs. Returns what was repaired of
    /// both folders, too. Waits while another bridge runs in the folder, or another take is in it.
    pub(crate) fn repair_and_lock(
        mut self,
        state_dir: &Path,
    ) -> Result<(Vec<Repair>, BridgeLiveness), Box<dyn std::error::Error + Send + Sync>> {
        self.repairs.extend(self.repair_state(state_dir)?);
        let lock = BridgeLiveness::acquire(state_dir, None)?;
        Ok((self.repairs, lock))
    }

    fn repair_state(&self, state_dir: &Path) -> Result<Vec<Repair>, RepairError> {
        let repairs = settle_state(state_dir, self.chown, Busy::Wait)?;
        log(&repairs);
        Ok(repairs)
    }
}

/// Repairs both folders for an install. No bridge may be running.
pub(crate) fn repair_for_an_install() -> Result<(), RepairError> {
    let state_dir = service_state_dir();
    log(&repair_both(&state_dir)?);
    give_to_the_service(&state_dir)
}

/// Repairs both folders. No bridge may be running.
pub(crate) fn repair_both(state_dir: &Path) -> Result<Vec<Repair>, RepairError> {
    settle_both(root_of(state_dir), state_dir)
}

/// Gives both folders to the service's account, whoever runs this (Windows). They are right already.
pub(crate) fn give_to_the_service(state_dir: &Path) -> Result<(), RepairError> {
    let root = root_of(state_dir).map(|root| (FolderKind::ServiceRoot, root));
    for (kind, path) in root.into_iter().chain([(FolderKind::ServiceState, state_dir)]) {
        with_privileges(kind, || {
            Dir::open_to_take(path)
                .and_then(|folder| platform::give_to_the_service(&folder, kind))
                .map_err(|error| not_taken(path, error))
        })?;
    }
    Ok(())
}

fn root_of(state_dir: &Path) -> Option<&Path> {
    (state_dir == service_state_dir()).then(|| state_dir.parent()).flatten()
}

// The repair ==========================================================================================================

fn with_privileges<R>(folder: FolderKind, f: impl FnOnce() -> Result<R, Reason>) -> Result<R, RepairError> {
    platform::privileged(f)
        .map_err(Reason::Privileges)
        .and_then(|done| done)
        .map_err(|reason| RepairError { folder, reason })
}

fn settle_both(root: Option<&Path>, state: &Path) -> Result<Vec<Repair>, RepairError> {
    let mut repairs = match root {
        Some(root) => settle_root(root, true)?,
        None => Vec::new(),
    };
    repairs.extend(settle_state(state, true, Busy::Refuse)?);
    Ok(repairs)
}

/// Repairs the folder at `path` as [`FolderKind::ServiceRoot`]. Hole keeps none of its files right in it, and no lock.
/// Two repairs at once do no harm: each sets an owner and permissions that are right for both.
fn settle_root(path: &Path, chown: bool) -> Result<Vec<Repair>, RepairError> {
    let kind = FolderKind::ServiceRoot;
    let mut repairs = Vec::new();
    with_privileges(kind, || loop {
        match judge(path, kind, None) {
            Judged::Right => return Ok(()),
            Judged::Missing => make_missing(path, kind)?,
            Judged::Unusable(Cause::Link) if chown => {
                if remove_link(path)? {
                    repairs.push(Repair::LinkRemoved(kind));
                }
            }
            Judged::Unusable(cause) => return Err(refused(path, cause)),
            Judged::Wrong(mismatch, _) if !chown => return Err(refused_as_wrong(path, mismatch)),
            Judged::Wrong(mismatch, folder) => {
                platform::unfreeze(&folder)
                    .and_then(|()| platform::open_up(&folder, kind, None))
                    .map_err(|error| not_taken(path, error))?;
                if let Some(mismatch) = platform::mismatch(&folder, kind, None).map_err(|e| unreadable(path, e))? {
                    return Err(still_wrong(path, mismatch));
                }
                let taken = Taken {
                    folder_changed: true,
                    ..Taken::nothing_yet(path, mismatch)
                };
                repairs.push(Repair::Taken(kind, taken));
            }
        }
    })?;
    Ok(repairs)
}

/// Repairs the folder at `path` as [`FolderKind::ServiceState`].
fn settle_state(path: &Path, chown: bool, busy: Busy) -> Result<Vec<Repair>, RepairError> {
    let kind = FolderKind::ServiceState;
    let mut repairs = Vec::new();
    with_privileges(kind, || loop {
        match judge(path, kind, None) {
            Judged::Right => return Ok(()),
            Judged::Missing => make_missing(path, kind)?,
            Judged::Unusable(Cause::Link) if chown => {
                if remove_link(path)? {
                    repairs.push(Repair::LinkRemoved(kind));
                }
            }
            Judged::Unusable(cause) => return Err(refused(path, cause)),
            Judged::Wrong(mismatch, _) if !chown => return Err(refused_as_wrong(path, mismatch)),
            Judged::Wrong(mismatch, folder) => {
                let mut taken = Taken::nothing_yet(path, mismatch);
                match take(kind, None, &folder, &mut taken) {
                    Ok(()) if taken.changed_nothing() => {}
                    Ok(()) => repairs.push(Repair::Taken(kind, taken)),
                    Err(Reason::InUse(_)) if busy == Busy::Wait => {
                        wait_until_free(&folder).map_err(|error| lock_failed(path, error))?;
                    }
                    Err(reason) => return Err(reason),
                }
            }
        }
    })?;
    Ok(repairs)
}

fn refused(path: &Path, cause: Cause) -> Reason {
    Reason::Refused {
        wrong: Vec::new(),
        unusable: vec![unusable_folder(path, cause)],
    }
}

/// Removes the link at `path`. `false` if somebody else was faster: the next look says what is there.
fn remove_link(path: &Path) -> Result<bool, Reason> {
    let (Some(above), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(refused(path, Cause::Link));
    };
    let removed = Dir::open(above, false, None).and_then(|above| {
        platform::unfreeze_file(&above, name)?;
        above.unlink(name)
    });
    match removed {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(not_taken(path, e)),
    }
}

/// Makes the folder at `path`. The next look says what is there, whoever was faster.
fn make_missing(path: &Path, kind: FolderKind) -> Result<(), Reason> {
    match make(path, kind, None) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(refused(path, Cause::NotMade(e.into()))),
        _ => Ok(()),
    }
}

/// Returns once nobody holds what a take needs. Somebody can hold it again by then, so the caller looks again.
fn wait_until_free(folder: &Dir) -> io::Result<()> {
    platform::wait_for_takes(folder)?;
    match BridgeLiveness::acquire_in(folder) {
        Ok(free) => drop(free),
        // What is at the name now is no lock file, and the take moves that away.
        Err(e) if Refused::from_error(&e).is_some() => {}
        Err(e) => return Err(e),
    }
    Ok(())
}

#[cfg(test)]
#[path = "service_tests.rs"]
mod service_tests;
