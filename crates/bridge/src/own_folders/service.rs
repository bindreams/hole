//! The folders of the installed service. The service repairs them when it starts, by the same take as
//! [`super::prepare`], with the rules of [`FolderKind::Service`]. A command makes a missing one and changes no other: it
//! uses a folder only when it is right.

use hole_common::logging::LogDir;
use hole_common::update_marker::service_log_dir;

use super::*;
use crate::cutover::service_state_dir;
use crate::ipc::{FoldersAtStart, IpcServer};
use crate::liveness::NotLocked;

/// One of the installed service's folders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ServiceFolder {
    /// The one the state folder is in. On Windows the socket and the log folder are in it too.
    Root,
    State,
    Logs,
}

impl ServiceFolder {
    /// How the folder is called in a text for a person.
    pub(super) fn called(self) -> &'static str {
        match self {
            ServiceFolder::Root => "the service's folder",
            ServiceFolder::State => "the service's state folder",
            ServiceFolder::Logs => "the service's log folder",
        }
    }
}

/// Where the installed service's folders are.
#[derive(Debug, Clone)]
pub struct ServiceFolders {
    pub root: PathBuf,
    /// In `root`.
    pub state: PathBuf,
    pub logs: PathBuf,
}

impl ServiceFolders {
    pub fn installed() -> ServiceFolders {
        let state = service_state_dir();
        ServiceFolders {
            root: state.parent().expect("a folder in one of the system's").to_path_buf(),
            state,
            logs: service_log_dir(),
        }
    }
}

/// What the service repaired. The text names no path and no account: every account can read the service's log.
#[derive(Debug, PartialEq, Eq)]
pub struct Repair {
    pub folder: ServiceFolder,
    pub change: Change,
}

impl Repair {
    /// What to log.
    pub fn summary(&self) -> String {
        let folder = self.folder.called();
        match &self.change {
            Change::LinkRemoved => format!(
                "There was a link in the place of {folder}. The link was removed, and what it led to was left as it is."
            ),
            Change::Taken(taken) if !taken.folder_changed => format!("Changed files in {folder}.{}", taken.changes()),
            Change::Taken(taken) => {
                let found = match taken.others_could_change {
                    true => format!("Other accounts could change {folder}"),
                    false => format!("The permissions of {folder} were not those Hole uses"),
                };
                format!("{found}. The permissions were repaired.{}", taken.changes())
            }
            Change::CutOff(taken) if !taken.folder_changed => format!(
                "Began to repair {folder}. Its permissions are as they were.{}",
                taken.changes()
            ),
            Change::CutOff(taken) => format!(
                "{}{}",
                closed_text(FolderKind::Service(self.folder), taken),
                taken.changes()
            ),
        }
    }

    fn to_report(&self) -> FolderRepair {
        match &self.change {
            Change::LinkRemoved => FolderRepair::LinkRemoved,
            Change::Taken(taken) | Change::CutOff(taken) if taken.folder_changed && taken.others_could_change => {
                FolderRepair::Permissions
            }
            Change::Taken(_) | Change::CutOff(_) => FolderRepair::None,
        }
    }
}

/// Of two things about the folders the one `Status` tells: the one that may have lost more.
fn worse(one: FolderRepair, other: FolderRepair) -> FolderRepair {
    match (one, other) {
        (FolderRepair::LinkRemoved, _) | (_, FolderRepair::LinkRemoved) => FolderRepair::LinkRemoved,
        (FolderRepair::Permissions, _) | (_, FolderRepair::Permissions) => FolderRepair::Permissions,
        (FolderRepair::LogFolderUnusable, _) | (_, FolderRepair::LogFolderUnusable) => FolderRepair::LogFolderUnusable,
        (FolderRepair::None, FolderRepair::None) => FolderRepair::None,
    }
}

/// Why one of the service's folders cannot be used.
#[derive(Debug, thiserror::Error)]
#[error("a folder of the installed service cannot be used")]
pub struct ServiceFolderError {
    pub folder: ServiceFolder,
    #[source]
    pub reason: Reason,
}

impl ServiceFolderError {
    /// The code of the system's error of the step that failed, on Windows the Win32 one.
    pub fn os_error(&self) -> Option<u32> {
        os_error_of(self.reason.error()?)
    }

    /// Whether this process may not look at the folder, or not make it.
    pub(crate) fn is_denied(&self) -> bool {
        let error = self.reason.error();
        error.is_some_and(|error| error.kind() == io::ErrorKind::PermissionDenied)
    }

    /// What to log, and to tell a person. Like [`Repair::summary`], it names no path and no account.
    pub fn text(&self) -> String {
        let folder = self.folder.called();
        match &self.reason {
            Reason::Refused { unusable, .. } => match unusable.first() {
                Some(found) => format!(
                    "Hole cannot use {folder}: {}",
                    crate::unsafe_folders::list_causes(&found.causes)
                ),
                None => format!("{folder} has the wrong permissions"),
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
            Reason::Replaced(_) => format!("{folder} was replaced while Hole looked at it"),
        }
    }
}

impl Reason {
    /// The system's error of the step that failed.
    fn error(&self) -> Option<&io::Error> {
        match self {
            Reason::Refused { unusable, .. } => {
                let mut causes = unusable.iter().flat_map(|folder| &folder.causes);
                causes.find_map(|cause| Some(cause.error()?.io()))
            }
            Reason::InUse(_) => None,
            Reason::NotTaken { error, .. } => Some(error),
            Reason::StillWrong(_) => None,
            Reason::Unreadable { error, .. } => Some(error.io()),
            Reason::Privileges(error) => Some(error),
            Reason::Replaced(_) => None,
        }
    }
}

/// The folder or the lock file that `error` is about, and what is wrong with it. `None` for any other error: its sources
/// say all there is. Not for a bridge that a person runs, whose folders are in their profile.
pub fn text_of(error: &(dyn std::error::Error + 'static)) -> Option<String> {
    if let Some(e) = util::error::find::<ServiceFolderError>(error) {
        return Some(e.text());
    }
    let not_locked = util::error::find::<NotLocked>(error)?;
    Some(format!("{not_locked} ({})", not_locked.path().display()))
}

/// Logs the error that ended the service. `what` failed.
pub fn log_failure(what: &str, error: &(dyn std::error::Error + 'static)) {
    match text_of(error) {
        Some(text) => tracing::error!(error, "{what}: {text}"),
        None => tracing::error!(error, "{what}"),
    }
}

/// Whether `name` is one of a file of Hole's.
fn is_own_name(name: &OsStr) -> bool {
    let kind = FolderKind::Service(ServiceFolder::State);
    name == LOCK_FILE_NAME || files::fixed(kind).any(|(own, _)| name == own) || files::numbered(kind, name).is_some()
}

/// The code of the system's error in `error`.
fn os_error_of(error: &io::Error) -> Option<u32> {
    util::error::raw_os_error(error).map(platform::system_code)
}

/// Whether another program has the file open in a way that keeps it from being renamed.
fn is_held_open(error: &io::Error) -> bool {
    os_error_of(error).is_some_and(platform::means_held_open)
}

/// [`settle`] for one of the service's folders.
fn settle_one(
    above: Option<&Dir>,
    path: &Path,
    folder: ServiceFolder,
    may: May<'_>,
    changed: &mut dyn FnMut(Repair),
) -> Result<Dir, ServiceFolderError> {
    let mut changed = |change| changed(Repair { folder, change });
    let kind = FolderKind::Service(folder);
    platform::privileged(|| settle(above, path, kind, None, may, &mut changed))
        .map_err(Reason::Privileges)
        .and_then(|settled| settled)
        .map_err(|reason| ServiceFolderError { folder, reason })
}

/// What a command, which repairs nothing, is told of.
fn nothing_changed(repair: Repair) {
    unreachable!("nothing was to be repaired: {repair:?}");
}

// The service =========================================================================================================

/// The service's folders but the state folder. Looked at first: the log and, on Windows, the socket are in them, and are
/// opened before the state folder is used.
pub struct OuterFolders {
    own: ServiceFolders,
    chown: bool,
    repairs: Vec<Repair>,
    /// `None` where the folder given is none of the installed service's: any other is in a folder that is not Hole's.
    root: Result<Option<Dir>, ServiceFolderError>,
    logs: Result<Option<Dir>, ServiceFolderError>,
}

impl OuterFolders {
    /// Makes them right for a start of the service with the folders `state_dir` and `log_dir`, before anything in them is
    /// used. Without `chown` a wrong one is an error.
    pub fn of_a_start(own: ServiceFolders, state_dir: &Path, log_dir: &Path, chown: bool) -> OuterFolders {
        let may = match chown {
            true => May::Take,
            false => May::Make,
        };
        OuterFolders::settle(own.clone(), state_dir == own.state, log_dir == own.logs, may)
    }

    /// Looks at them for a command that logs in `log_dir`, before it opens its log. `None` if that is none of the
    /// service's folders, or without elevation, which it takes to write in one.
    ///
    /// A wrong folder that no other account could change will do for a log: it is written through handles and changes no
    /// list. It will not do for the records, as a save changes the folder's list and the service would then find it right.
    pub fn of_a_log(own: ServiceFolders, log_dir: &Path, elevated: bool) -> Option<OuterFolders> {
        let in_root = is_in(log_dir, &own.root);
        let in_logs = is_in(log_dir, &own.logs);
        (elevated && (in_root || in_logs)).then(|| OuterFolders::settle(own, in_root, in_logs, May::MakeOrTolerate))
    }

    fn settle(own: ServiceFolders, root: bool, logs: bool, may: May<'_>) -> OuterFolders {
        let mut repairs = Vec::new();
        let mut settle = |above, path, folder| settle_one(above, path, folder, may, &mut |r| repairs.push(r)).map(Some);
        let root = match root {
            true => settle(None, &own.root, ServiceFolder::Root),
            false => Ok(None),
        };
        let logs_in_root = own.logs.parent() == Some(own.root.as_path());
        let logs = match (&root, logs) {
            (_, false) => Ok(None),
            // Nothing is done in a folder that cannot be used.
            (Err(_), true) if logs_in_root => Ok(None),
            (Ok(above), true) if logs_in_root => settle(above.as_ref(), &own.logs, ServiceFolder::Logs),
            (_, true) => settle(None, &own.logs, ServiceFolder::Logs),
        };
        OuterFolders {
            own,
            chown: may.take(),
            repairs,
            root,
            logs,
        }
    }

    /// Where the log is opened that was to be in `log_dir`: in the folder that was looked at, if it is that one. An error
    /// if it is, or is in, a folder that cannot be used. Asked once: the open folder is handed over.
    pub fn log_dir<'a>(&mut self, log_dir: &'a Path) -> Result<LogDir<'a>, &ServiceFolderError> {
        if let Err(e) = &self.root {
            if is_in(log_dir, &self.own.root) {
                return Err(e);
            }
        }
        match &mut self.logs {
            Err(e) if is_in(log_dir, &self.own.logs) => Err(e),
            Ok(logs) if log_dir == self.own.logs => Ok(LogDir::Open(logs.take().expect("the log is opened once"))),
            Err(_) | Ok(_) => Ok(LogDir::Path(log_dir)),
        }
    }

    /// Logs what was repaired and what could not be, once the log is open.
    pub fn log(&self) {
        for repair in &self.repairs {
            tracing::warn!("{}", repair.summary());
        }
        for e in [self.root.as_ref().err(), self.logs.as_ref().err()]
            .into_iter()
            .flatten()
        {
            tracing::warn!("{}", e.text());
        }
    }

    /// For a start of the service. An error ends the start: nothing is opened in its folder then. A log folder that cannot
    /// be used ends no start.
    pub(crate) fn root_usable(self) -> Result<StartFolders, ServiceFolderError> {
        Ok(StartFolders {
            root: self.root?,
            chown: self.chown,
            repairs: self.repairs,
            logs_unusable: self.logs.is_err(),
        })
    }
}

/// [`OuterFolders`] of a service that can start.
pub(crate) struct StartFolders {
    root: Option<Dir>,
    chown: bool,
    repairs: Vec<Repair>,
    logs_unusable: bool,
}

impl StartFolders {
    /// The rest of a start, once `server` has its socket and before it serves: repairs the state folder, takes the lock in
    /// it that a bridge holds while it runs, and makes `Status` tell of the folders. Waits while another bridge runs in the
    /// folder.
    pub(crate) async fn enter_state(
        mut self,
        state_dir: &Path,
        server: &IpcServer,
    ) -> Result<BridgeLiveness, Box<dyn std::error::Error + Send + Sync>> {
        let state_dir = state_dir.to_path_buf();
        let entered = tokio::task::spawn_blocking(move || {
            let lock = self.repair_and_lock(&state_dir, &wait_until_free)?;
            let found = FoldersAtStart {
                repair: self.report(),
                logs_unusable: self.logs_unusable,
            };
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>((found, lock))
        });
        let (found, lock) = entered.await??;
        server.report_folders(found);
        Ok(lock)
    }

    /// `wait` returns once no bridge runs in the folder it is given.
    fn repair_and_lock(
        &mut self,
        state_dir: &Path,
        wait: &dyn Fn(&Dir) -> io::Result<()>,
    ) -> Result<BridgeLiveness, Box<dyn std::error::Error + Send + Sync>> {
        let may = match self.chown {
            true => May::TakeWhenFree(wait),
            false => May::Make,
        };
        let mut changed = |repair: Repair| {
            tracing::warn!("{}", repair.summary());
            self.repairs.push(repair);
        };
        let state = settle_one(self.root.as_ref(), state_dir, ServiceFolder::State, may, &mut changed)?;
        lock_where_judged(&state, state_dir, |state| {
            let locked = BridgeLiveness::acquire_in(state);
            Ok(locked.map_err(NotLocked::at(&state_dir.join(LOCK_FILE_NAME)))?)
        })
    }

    /// What `Status` says until the service ends.
    fn report(&self) -> FolderRepair {
        let of_the_logs = match self.logs_unusable {
            true => FolderRepair::LogFolderUnusable,
            false => FolderRepair::None,
        };
        self.repairs.iter().map(Repair::to_report).fold(of_the_logs, worse)
    }
}

/// Takes the lock with `lock` in the open folder `state`, which was judged at `path`.
///
/// The state files are opened by `path`. While the lock is held it leads to the judged folder: Windows renames no folder
/// that an open file is in, and macOS lets only root rename these. Before that, a program that has the folder open can move
/// it on Windows, so the path is looked up after the lock.
fn lock_where_judged<E: From<ServiceFolderError>>(
    state: &Dir,
    path: &Path,
    lock: impl FnOnce(&Dir) -> Result<BridgeLiveness, E>,
) -> Result<BridgeLiveness, E> {
    let lock = lock(state)?;
    let is_the_judged_one = find(path).and_then(|found| match found {
        Found::Folder(there) => Ok(FileId::of(there.file())? == FileId::of(state.file())?),
        Found::Missing => Ok(false),
        Found::Unusable(_) => Ok(false),
    });
    let reason = match is_the_judged_one {
        Ok(true) => return Ok(lock),
        Ok(false) => Reason::Replaced(path.to_path_buf()),
        Err(e) => refused_as_unusable(path, Cause::Unreadable(e.into())),
    };
    let folder = ServiceFolder::State;
    Err(ServiceFolderError { folder, reason }.into())
}

/// Whether `dir` is `folder` or in it, however its path is spelled.
fn is_in(dir: &Path, folder: &Path) -> bool {
    if dir.starts_with(folder) {
        return true;
    }
    let route = |path: &Path| -> io::Result<(Route, Vec<String>)> {
        let path = std::path::absolute(path)?;
        let route = Route::of(&path)?;
        let names: Vec<String> = path
            .components()
            .map(|name| name.as_os_str().to_string_lossy().to_lowercase())
            .collect();
        let missing = names[names.len().saturating_sub(route.missing)..].to_vec();
        Ok((route, missing))
    };
    // No log is opened by a path that has no route.
    let (Ok((dir, dir_missing)), Ok((folder, folder_missing))) = (route(dir), route(folder)) else {
        return false;
    };
    let Some(end) = folder.through.last() else {
        return false;
    };
    match folder_missing.is_empty() {
        true => dir.through.contains(end),
        // What is not there yet has only its name to go by.
        false => dir.through.last() == Some(end) && dir_missing.starts_with(&folder_missing),
    }
}

// The commands that release the covers ================================================================================

/// Opens the state folder, if it and the folder it is in are right, for a command that saves its records there. A missing
/// one is made only for an `elevated` command: what it makes is the service's.
pub(crate) fn open_state(own: &ServiceFolders, elevated: bool) -> Result<Dir, ServiceFolderError> {
    let may = match elevated {
        true => May::Make,
        false => May::Nothing,
    };
    let root = settle_one(None, &own.root, ServiceFolder::Root, may, &mut nothing_changed)?;
    settle_one(Some(&root), &own.state, ServiceFolder::State, may, &mut nothing_changed)
}

/// Why there is no lock in the state folder [`open_state`] returned.
#[derive(Debug, thiserror::Error)]
pub(crate) enum StateNotLocked {
    #[error("a bridge runs in the service's state folder")]
    BridgeRuns,
    #[error("the lock file could not be opened or locked")]
    NoLock(#[source] io::Error),
    #[error("the service's state folder cannot be used")]
    Folder(#[from] ServiceFolderError),
}

/// Takes the lock in the state folder [`open_state`] returned.
pub(crate) fn lock_state(own: &ServiceFolders, state: &Dir) -> Result<BridgeLiveness, StateNotLocked> {
    let lock = |state: &Dir| {
        let locked = BridgeLiveness::try_acquire_in(state).map_err(StateNotLocked::NoLock)?;
        locked.ok_or(StateNotLocked::BridgeRuns)
    };
    platform::privileged(|| lock_where_judged(state, &own.state, lock)).map_err(StateNotLocked::NoLock)?
}

/// Takes the lock in what is at the state folder's path, right or wrong, that keeps a bridge from starting in it. `None`
/// while a bridge holds it. An error if there is no lock to be had: what a link leads to is not the service's, so none is
/// taken there.
pub(crate) fn try_lock_state(own: &ServiceFolders) -> io::Result<Option<BridgeLiveness>> {
    let folder = |found| match found {
        Found::Folder(folder) => Ok(folder),
        Found::Missing => Err(io::Error::from(io::ErrorKind::NotFound)),
        Found::Unusable(_) => Err(io::Error::from(io::ErrorKind::NotADirectory)),
    };
    platform::privileged(|| {
        let root = find(&own.root).and_then(folder)?;
        let state = find_in(Some(&root), &own.state).and_then(folder)?;
        BridgeLiveness::try_acquire_in(&state)
    })
    .and_then(|locked| locked)
}

/// Gives the state folder, which is right, back to the service's account, whoever runs this (Windows): a file written in
/// it gave the person who runs this an entry in its access list.
pub(crate) fn give_to_the_service(state: &Dir) {
    let kind = FolderKind::Service(ServiceFolder::State);
    let given = platform::privileged(|| platform::give_to_the_service(state, kind)).and_then(|given| given);
    if let Err(e) = given {
        tracing::warn!(
            error = &e as &dyn std::error::Error,
            "could not give the state folder back to the service"
        );
    }
}

#[cfg(test)]
#[path = "service_tests.rs"]
pub(crate) mod service_tests;
