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

/// Where the installed service's folders are, and the account they belong to.
#[derive(Debug, Clone)]
pub struct ServiceFolders {
    pub root: PathBuf,
    /// In `root`.
    pub state: PathBuf,
    pub logs: PathBuf,
    pub account: ServiceAccount,
}

impl ServiceFolders {
    pub fn installed() -> ServiceFolders {
        let state = service_state_dir();
        ServiceFolders {
            root: state.parent().expect("a folder in one of the system's").to_path_buf(),
            state,
            logs: service_log_dir(),
            account: ServiceAccount::installed(),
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
            Reason::Refused { unusable, .. } => crate::unsafe_folders::first_error(unusable),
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

/// [`settle_one`] for the state folder of a service that runs as `account`.
fn settle_state(
    above: Option<&Dir>,
    path: &Path,
    account: &ServiceAccount,
    may: May<'_>,
    changed: &mut dyn FnMut(Repair),
) -> Result<JudgedState, ServiceFolderError> {
    Ok(JudgedState {
        folder: settle_one(above, path, ServiceFolder::State, may, changed)?,
        path: path.to_path_buf(),
        account: StateAccount::Service(account.clone()),
    })
}

/// The state folder was judged, and cannot be used after all.
fn state_unusable(reason: Reason) -> ServiceFolderError {
    ServiceFolderError {
        folder: ServiceFolder::State,
        reason,
    }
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
            account: self.own.account,
            chown: self.chown,
            repairs: self.repairs,
            logs_unusable: self.logs.is_err(),
        })
    }
}

/// [`OuterFolders`] of a service that can start.
pub(crate) struct StartFolders {
    root: Option<Dir>,
    account: ServiceAccount,
    chown: bool,
    repairs: Vec<Repair>,
    logs_unusable: bool,
}

impl StartFolders {
    /// The rest of a start, once `server` has its socket and before it serves: repairs the state folder, takes the lock in
    /// it that a bridge holds while it runs, and makes `Status` tell of the folders. Waits while another bridge runs in the
    /// folder. Returns the lock, and the folder that the public status is in: `None` for a bridge that is not the installed
    /// service.
    pub(crate) async fn enter_state(
        mut self,
        state_dir: &Path,
        server: &IpcServer,
    ) -> Result<(JudgedLock, Option<Dir>), Box<dyn std::error::Error + Send + Sync>> {
        let state_dir = state_dir.to_path_buf();
        let entered = tokio::task::spawn_blocking(move || {
            let lock = self.repair_and_lock(&state_dir, &wait_until_free)?;
            let found = FoldersAtStart {
                repair: self.report(),
                logs_unusable: self.logs_unusable,
            };
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>((found, lock, self.open_root()))
        });
        let (found, lock, root) = entered.await??;
        server.report_folders(found);
        Ok((lock, root))
    }

    /// The folder the state folder is in, open to every account that may read it. A failure is only logged: those accounts
    /// then cannot tell what the service does.
    fn open_root(self) -> Option<Dir> {
        let root = self.root?;
        if let Err(e) = platform::open_to_readers(&root, FolderKind::Service(ServiceFolder::Root)) {
            tracing::warn!(
                error = &e as &dyn std::error::Error,
                "other accounts cannot read the public status: the service's folder is closed to them"
            );
        }
        Some(root)
    }

    /// `wait` returns once no bridge runs in the folder it is given.
    fn repair_and_lock(
        &mut self,
        state_dir: &Path,
        wait: &dyn Fn(&Dir) -> io::Result<()>,
    ) -> Result<JudgedLock, Box<dyn std::error::Error + Send + Sync>> {
        let may = match self.chown {
            true => May::TakeWhenFree(wait),
            false => May::Make,
        };
        let mut changed = |repair: Repair| {
            tracing::warn!("{}", repair.summary());
            self.repairs.push(repair);
        };
        let state = settle_state(self.root.as_ref(), state_dir, &self.account, may, &mut changed)?;
        state.lock_with(
            |folder| state.wait_for_the_lock(folder, None),
            |reason| state_unusable(reason).into(),
        )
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

/// Opens the state folder, if it and the folder it is in are right, for an elevated command that saves its records there.
/// A missing one is made: it is the service's.
pub(crate) fn open_state(own: &ServiceFolders) -> Result<JudgedState, ServiceFolderError> {
    let root = settle_one(None, &own.root, ServiceFolder::Root, May::Make, &mut nothing_changed)?;
    settle_state(Some(&root), &own.state, &own.account, May::Make, &mut nothing_changed)
}

/// The lock in the state folder, for an install, which the service starts in right after. The folder is made, or repaired
/// as that start would do it, and `changed` is told what was done. Waits while a bridge or an `unlock` runs in the folder,
/// after it has called `waits`.
#[cfg(target_os = "macos")]
pub(crate) fn enter_state_for_install(
    own: &ServiceFolders,
    changed: &mut dyn FnMut(Repair),
    waits: &dyn Fn(),
) -> Result<JudgedLock, Box<dyn std::error::Error + Send + Sync>> {
    let wait = |folder: &Dir| {
        waits();
        wait_until_free(folder)
    };
    let root = settle_one(None, &own.root, ServiceFolder::Root, May::Take, changed)?;
    let state = settle_state(Some(&root), &own.state, &own.account, May::TakeWhenFree(&wait), changed)?;
    match lock_state(&state) {
        Err(StateNotLocked::BridgeRuns) => {
            waits();
            state.lock(None)
        }
        locked => Ok(locked?),
    }
}

/// The lock file of [`lock_registration`].
#[cfg(target_os = "macos")]
const REGISTRATION_LOCK: &str = "registration.lock";

/// The lock that an install and an uninstall hold from their first step to their last, so that they take turns. It is in
/// the log folder, which an uninstall leaves. The folder is made, or repaired as a start of the service would do it, and
/// `changed` is told what was done. Waits while another holds the lock, after it has called `waits`.
#[cfg(target_os = "macos")]
pub(crate) fn lock_registration(
    own: &ServiceFolders,
    changed: &mut dyn FnMut(Repair),
    waits: &dyn Fn(),
) -> io::Result<file_lock::Exclusive> {
    let logs = settle_one(None, &own.logs, ServiceFolder::Logs, May::Take, changed).map_err(io::Error::other)?;
    let name = OsStr::new(REGISTRATION_LOCK);
    if let Some(lock) = file_lock::Exclusive::try_acquire_in(&logs, name)? {
        return Ok(lock);
    }
    waits();
    file_lock::Exclusive::acquire_in(&logs, name, None)
}

/// The lock file of [`lock_service_access`].
#[cfg(target_os = "windows")]
pub(super) const SERVICE_ACCESS_LOCK: &str = "service-access.lock";

/// The lock of whoever changes the service's access list. Waits while another holds it. It is in the state folder, where
/// only administrators can open it and so keep others waiting. An error if that folder is wrong.
///
/// The start-type lock is no substitute: an uninstall holds it while it waits for the service to end, which may be waiting
/// for this one.
#[cfg(target_os = "windows")]
pub(crate) fn lock_service_access(own: &ServiceFolders) -> io::Result<file_lock::Exclusive> {
    let state = open_state(own).map_err(io::Error::other)?;
    file_lock::Exclusive::acquire_in(&state.folder, OsStr::new(SERVICE_ACCESS_LOCK), None)
}

/// Why there is no lock in the state folder [`open_state`] returned.
#[derive(Debug, thiserror::Error)]
pub(crate) enum StateNotLocked {
    #[error("a bridge runs in the service's state folder")]
    BridgeRuns,
    #[error("the lock file could not be opened or locked")]
    NoLock(#[source] io::Error),
    #[error("the service's state folder cannot be used")]
    Folder(#[source] ServiceFolderError),
}

/// Takes the lock in the state folder [`open_state`] returned.
pub(crate) fn lock_state(state: &JudgedState) -> Result<JudgedLock, StateNotLocked> {
    let lock = |folder: &Dir| {
        let locked = BridgeLiveness::try_acquire_in(folder).map_err(StateNotLocked::NoLock)?;
        locked.ok_or(StateNotLocked::BridgeRuns)
    };
    let refused = |reason| StateNotLocked::Folder(state_unusable(reason));
    platform::privileged(|| state.lock_with(lock, refused)).map_err(StateNotLocked::NoLock)?
}

/// What is at the state folder's path, right or wrong. An error if that is a link, which leads to nothing of the service's,
/// or no folder.
fn find_state(own: &ServiceFolders) -> io::Result<Dir> {
    let folder = |found| match found {
        Found::Folder(folder) => Ok(folder),
        Found::Missing => Err(io::Error::from(io::ErrorKind::NotFound)),
        Found::Unusable(_) => Err(io::Error::from(io::ErrorKind::NotADirectory)),
    };
    let root = find(&own.root).and_then(folder)?;
    find_in(Some(&root), &own.state).and_then(folder)
}

/// Takes the lock in what is at the state folder's path, right or wrong, that keeps a bridge from starting in it. `None`
/// while a bridge holds it. An error if there is no lock to be had.
pub(crate) fn try_lock_state(own: &ServiceFolders) -> io::Result<Option<BridgeLiveness>> {
    platform::privileged(|| BridgeLiveness::try_acquire_in(&find_state(own)?)).and_then(|locked| locked)
}

/// Whether a bridge runs in the state folder, for a process that is not elevated: it makes nothing, no lock file either.
/// An error if this process cannot tell.
pub(crate) fn a_bridge_runs(own: &ServiceFolders) -> io::Result<bool> {
    let state = find_state(own)?;
    // Every bridge has made the file by the time it holds the lock.
    if state.kind_of(OsStr::new(LOCK_FILE_NAME))?.is_none() {
        return Ok(false);
    }
    Ok(BridgeLiveness::try_acquire_in(&state)?.is_none())
}

/// Gives the state folder, which is right, and Hole's files in it to the service's account alone (Windows). For what an
/// earlier version left there: its `hole bridge unlock` added an entry for the person who ran it. Nothing this version
/// writes needs it.
///
/// A file of the folder's owner's could not be read any more once they do not own the folder. So the folder changes hands
/// last, not while such a file is still theirs, and once its list no longer lets them put another one there.
pub(crate) fn give_to_the_service(folder: &Dir, account: &ServiceAccount) {
    let kind = FolderKind::Service(ServiceFolder::State);
    let warn = |what: &OsStr, error: io::Error| {
        tracing::warn!(
            error = &error as &dyn std::error::Error,
            "could not give {} to the service",
            what.to_string_lossy()
        );
    };
    let the_folder = OsStr::new("the state folder");
    let given = platform::privileged(|| {
        platform::close_to_persons(folder, kind, account)?;
        let mut all_given = true;
        let mut give = |name: &OsStr| {
            match platform::give_file_to_the_service(folder, name, account) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => warn(name, e),
                Ok(()) | Err(_) => {}
            }
            if let Err(e) = platform::give_file_of_the_folders_owner(folder, name, account) {
                warn(name, e);
                all_given = false;
            }
        };
        give(OsStr::new(LOCK_FILE_NAME));
        files::each(
            kind,
            folder,
            |error| error,
            |name, _| {
                give(name);
                Ok(())
            },
        )?;
        match all_given {
            true => platform::give_to_the_service(folder, kind, account),
            false => Ok(()),
        }
    });
    if let Err(e) = given.and_then(|given| given) {
        warn(the_folder, e);
    }
}

#[cfg(test)]
#[path = "service_tests.rs"]
pub(crate) mod service_tests;
