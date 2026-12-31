//! The folders of the installed service, checked and repaired at every start of the service and by the commands that
//! release the covers. By the same take as [`super::prepare`], with the rules of [`FolderKind::ServiceState`],
//! [`FolderKind::ServiceLogs`] and [`FolderKind::ServiceRoot`]. Any other command leaves a wrong folder for the service,
//! so that the service has the repair to tell of in `Status`.

use hole_common::update_marker::service_log_dir;

use super::*;
use crate::cutover::service_state_dir;

/// What was repaired.
#[derive(Debug, PartialEq, Eq)]
pub enum Repair {
    /// There was a link at the folder's name. It was removed; what it led to was not touched.
    LinkRemoved(FolderKind),
    Taken(FolderKind, Taken),
    /// The folder was closed to other accounts, and then the take failed. The next one finds it closed.
    Closed(FolderKind, Taken),
}

/// Why a folder could not be repaired. The text names no path and no account: every account can read the service's log.
#[derive(Debug, thiserror::Error)]
#[error("{}", self.text())]
pub struct RepairError {
    pub folder: FolderKind,
    pub reason: Reason,
    /// What was repaired before that.
    pub repairs: Vec<Repair>,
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
        FolderKind::ServiceLogs => "the service's log folder",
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
            Repair::Taken(folder, taken) => {
                let folder = called(*folder);
                let found = match taken.others_could_change {
                    true => format!("Other accounts could change {folder}"),
                    false => format!("The permissions of {folder} were not those Hole uses"),
                };
                format!("{found}. The permissions were repaired.{}", taken.changes())
            }
            Repair::Closed(folder, taken) => format!("{}{}", closed(*folder, taken), taken.changes()),
        }
    }

    fn to_report(&self) -> FolderRepair {
        match self {
            Repair::LinkRemoved(_) => FolderRepair::LinkRemoved,
            Repair::Taken(_, taken) => taken.to_report(),
            Repair::Closed(_, taken) => taken.to_report(),
        }
    }
}

/// What to log of a take that has closed the folder and not repaired it yet.
pub(super) fn closed(folder: FolderKind, taken: &Taken) -> String {
    let could = match taken.others_could_change {
        true => "could change",
        false => "had access to",
    };
    format!("Other accounts {could} {}. It is closed to them now.", called(folder))
}

/// What to tell the person who ran the command that made `repairs`: each of them, then what to check, as the dashboard
/// does after a repair by the service.
pub(crate) fn told(repairs: &[Repair]) -> Vec<String> {
    let mut told: Vec<String> = repairs.iter().map(Repair::summary).collect();
    let any = |kind| repairs.iter().any(|repair| repair.to_report() == kind);
    if any(FolderRepair::Permissions) {
        told.push("Check that the servers and the filter rules are yours, then restart the computer.".to_owned());
    }
    if any(FolderRepair::LinkRemoved) {
        told.push("Check your settings: some may be missing.".to_owned());
    }
    told
}

/// What `Status` says of `repairs`: that a folder was closed if another account could change it, and always that a link
/// was removed.
pub(crate) fn to_report(repairs: &[Repair]) -> FolderRepair {
    repairs.iter().map(Repair::to_report).fold(FolderRepair::None, worse)
}

/// Of two repairs the one to tell: the one that may have lost more.
fn worse(one: FolderRepair, other: FolderRepair) -> FolderRepair {
    match (one, other) {
        (FolderRepair::LinkRemoved, _) | (_, FolderRepair::LinkRemoved) => FolderRepair::LinkRemoved,
        (FolderRepair::Permissions, _) | (_, FolderRepair::Permissions) => FolderRepair::Permissions,
        (FolderRepair::None, FolderRepair::None) => FolderRepair::None,
    }
}

fn log(repairs: &[Repair]) {
    for repair in repairs {
        tracing::warn!("{}", repair.summary());
    }
}

/// Logs `repair`, which was just made, and adds it to `repairs`.
fn made(repairs: &mut Vec<Repair>, repair: Repair) {
    log(std::slice::from_ref(&repair));
    repairs.push(repair);
}

impl RepairError {
    /// Whether a bridge runs in the folder.
    pub fn is_in_use(&self) -> bool {
        matches!(self.reason, Reason::InUse(_))
    }

    /// The code of the system's error of the step that failed, on Windows the Win32 one.
    pub fn os_error(&self) -> Option<u32> {
        match &self.reason {
            Reason::Refused { unusable, .. } => {
                let mut causes = unusable.iter().flat_map(|folder| &folder.causes);
                causes.find_map(|cause| os_error_of(cause.error()?.io()))
            }
            Reason::InUse(_) => None,
            Reason::NotTaken { error, .. } => os_error_of(error),
            Reason::StillWrong(_) => None,
            Reason::Unreadable { error, .. } => os_error_of(error.io()),
            Reason::Privileges(error) => os_error_of(error),
        }
    }

    fn text(&self) -> String {
        let folder = called(self.folder);
        match &self.reason {
            Reason::Refused { unusable, .. } => match unusable.first() {
                Some(found) => format!(
                    "cannot use {folder}: {}",
                    crate::unsafe_folders::list_causes(&found.causes)
                ),
                None => format!("the permissions of {folder} are not those Hole uses. They were left as they are"),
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

/// The code of the system's error in `error`.
fn os_error_of(error: &io::Error) -> Option<u32> {
    util::error::raw_os_error(error).map(platform::system_code)
}

/// Whether another program has the file open in a way that keeps it from being renamed.
fn is_held_open(error: &io::Error) -> bool {
    os_error_of(error).is_some_and(platform::means_held_open)
}

// What the callers call ===============================================================================================

/// What a command does with the service's folders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Treatment {
    /// It repairs them, unless a bridge runs in the state folder: then it changes nothing.
    RepairUnlessInUse,
    /// It repairs the outer ones even while a bridge runs, which it may stop later, and then the state folder.
    Repair,
    /// It makes a missing outer folder, and leaves a wrong one for the service.
    MakeMissing,
}

/// The folders around the service's state folder: the one it is in, and the log folder. Looked at first, by the service
/// and by the commands: the log and, on Windows, the socket are in them, and are opened before the state folder is used.
#[derive(Debug)]
pub struct OuterFolders {
    chown: bool,
    made_for: MadeFor,
    root: Result<Vec<Repair>, RepairError>,
    logs: Result<Vec<Repair>, RepairError>,
}

impl OuterFolders {
    /// Repairs them for a start of the service with these folders, before anything in them is used. Only the installed
    /// service's own are looked at: any other is in a folder that is not Hole's.
    pub fn of_a_start(state_dir: &Path, log_dir: &Path, chown: bool) -> OuterFolders {
        let logs = service_log_dir();
        let logs = (log_dir == logs).then_some(logs.as_path());
        OuterFolders::settle(root_of(state_dir), logs, chown, MadeFor::ThisAccount)
    }

    /// Looks at them for a command that works on the service's folders or logs in one, before it opens its log. What it
    /// makes or repairs is the service's afterwards, whoever runs the command. Without elevation nothing is looked at.
    pub fn of_a_command(treatment: Treatment, elevated: bool) -> OuterFolders {
        if !elevated {
            return OuterFolders::not_looked_at(|| Reason::Privileges(io::ErrorKind::PermissionDenied.into()));
        }
        let (state_dir, logs) = (service_state_dir(), service_log_dir());
        let settle = |chown| OuterFolders::settle(root_of(&state_dir), Some(&logs), chown, MadeFor::TheService);
        let repair = || {
            let outer = settle(true);
            outer.give_back(root_of(&state_dir), &logs);
            outer
        };
        match treatment {
            Treatment::RepairUnlessInUse => OuterFolders::unless_a_bridge_runs(&state_dir, repair),
            Treatment::Repair => repair(),
            Treatment::MakeMissing => settle(false),
        }
    }

    /// `repair`, during which no bridge starts in the state folder. Nothing if one runs there.
    fn unless_a_bridge_runs(state_dir: &Path, repair: impl FnOnce() -> OuterFolders) -> OuterFolders {
        match lock_unrepaired(state_dir) {
            Some(_no_bridge_starts) => repair(),
            None => OuterFolders::not_looked_at(|| Reason::InUse(state_dir.to_path_buf())),
        }
    }

    fn give_back(&self, root: Option<&Path>, logs: &Path) {
        let (Some(root), Ok(_)) = (root, &self.root) else {
            return;
        };
        give_to_the_service(root, FolderKind::ServiceRoot);
        if self.logs.is_ok() {
            give_to_the_service(logs, FolderKind::ServiceLogs);
        }
    }

    fn not_looked_at(why: impl Fn() -> Reason) -> OuterFolders {
        let not_looked_at = |folder| {
            Err(RepairError {
                folder,
                reason: why(),
                repairs: Vec::new(),
            })
        };
        OuterFolders {
            chown: false,
            made_for: MadeFor::ThisAccount,
            root: not_looked_at(FolderKind::ServiceRoot),
            logs: not_looked_at(FolderKind::ServiceLogs),
        }
    }

    fn settle(root: Option<&Path>, logs: Option<&Path>, chown: bool, made_for: MadeFor) -> OuterFolders {
        let settle =
            |path: Option<&Path>, kind| path.map_or(Ok(Vec::new()), |path| settle_outer(path, kind, chown, made_for));
        let settled_root = settle(root, FolderKind::ServiceRoot);
        // Nothing is done in a folder that is not right.
        let logs = logs.filter(|logs| settled_root.is_ok() || !root.is_some_and(|root| logs.starts_with(root)));
        OuterFolders {
            chown,
            made_for,
            logs: settle(logs, FolderKind::ServiceLogs),
            root: settled_root,
        }
    }

    /// Why no log may be opened in `log_dir`: it is, or is in, a folder that is not right.
    pub fn why_not_log_in(&self, log_dir: &Path) -> Option<&RepairError> {
        let root = self.root.as_ref().err();
        let logs = self.logs.as_ref().err();
        root.filter(|_| is_in_the_root(log_dir))
            .or_else(|| logs.filter(|_| is_in(log_dir, &service_log_dir())))
    }

    /// Logs again what was repaired, once the log is open.
    pub fn log(&self) {
        for folder in [&self.root, &self.logs] {
            match folder {
                Ok(repairs) => log(repairs),
                Err(e) => log(&e.repairs),
            }
        }
    }

    /// Why the service cannot start, or the command cannot go on. A log folder that could not be repaired is no reason:
    /// nothing is logged there.
    pub(crate) fn root_repaired(self) -> Result<RootRepaired, RepairError> {
        let of_the_logs = self.logs.unwrap_or_else(|e| e.repairs);
        match self.root {
            Ok(mut repairs) => {
                repairs.extend(of_the_logs);
                Ok(RootRepaired {
                    chown: self.chown,
                    made_for: self.made_for,
                    repairs,
                })
            }
            Err(mut e) => {
                e.repairs.extend(of_the_logs);
                Err(e)
            }
        }
    }

    /// Repairs the state folder too, for a command, and returns every repair. A folder that is wrong must have no bridge
    /// running in it. The folder is the service's afterwards, whatever the command does next.
    pub(crate) fn repair_state(self, state_dir: &Path) -> Result<Vec<Repair>, RepairError> {
        let repairs = self.root_repaired()?.repair_state(state_dir, Busy::Refuse)?;
        if let Err(e) = give_the_state_folder_back(state_dir) {
            tracing::warn!(
                error = &e as &dyn std::error::Error,
                "could not give the state folder back to the service"
            );
        }
        Ok(repairs)
    }
}

/// Whether `dir` is one of the service's folders, or in one.
pub fn is_in_the_services_folders(dir: &Path) -> bool {
    is_in_the_root(dir) || is_in(dir, &service_log_dir())
}

fn is_in_the_root(dir: &Path) -> bool {
    service_state_dir().parent().is_some_and(|root| is_in(dir, root))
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

/// [`OuterFolders`], when the service can go on.
#[derive(Debug)]
pub(crate) struct RootRepaired {
    chown: bool,
    made_for: MadeFor,
    repairs: Vec<Repair>,
}

impl RootRepaired {
    /// Repairs the state folder, then takes the lock in it that a bridge holds while it runs. Waits while another bridge
    /// runs in the folder, or another take is in it. Returns what `Status` says until the service ends.
    pub(crate) fn repair_and_lock(
        self,
        state_dir: &Path,
    ) -> Result<(FolderRepair, BridgeLiveness), Box<dyn std::error::Error + Send + Sync>> {
        let repairs = self.repair_state(state_dir, Busy::Wait)?;
        let lock = BridgeLiveness::acquire(state_dir, None)?;
        Ok((to_report(&repairs), lock))
    }

    fn repair_state(mut self, state_dir: &Path, busy: Busy) -> Result<Vec<Repair>, RepairError> {
        match settle_state(state_dir, self.chown, busy, self.made_for) {
            Ok(repairs) => {
                self.repairs.extend(repairs);
                Ok(self.repairs)
            }
            Err(mut e) => {
                self.repairs.append(&mut e.repairs);
                e.repairs = self.repairs;
                Err(e)
            }
        }
    }
}

/// Gives the state folder, which is right, back to the service, under the lock that keeps a bridge from starting in it.
/// While a bridge holds the lock nothing is given back: that bridge uses the folder as it is.
fn give_the_state_folder_back(state_dir: &Path) -> io::Result<()> {
    if let Some(_no_bridge_starts) = BridgeLiveness::try_acquire(state_dir, None)? {
        give_to_the_service(state_dir, FolderKind::ServiceState);
    }
    Ok(())
}

/// Gives the folder at `path`, which is right, to the service's account, whoever runs this (Windows): a repair, or a file
/// written in the state folder, gave the person who runs this an entry in its access list.
pub(crate) fn give_to_the_service(path: &Path, kind: FolderKind) {
    let given = with_privileges(kind, || {
        Dir::open_to_take(path)
            .and_then(|folder| platform::give_to_the_service(&folder, kind))
            .map_err(|error| not_taken(path, error))
    });
    if let Err(e) = given {
        tracing::warn!("could not give a folder back to the service: {e}");
    }
}

/// What a release finds in a state folder that could not be repaired.
pub(crate) struct Unrepaired {
    /// Keeps a bridge from starting in it. `None` if there is no folder, or the lock file cannot be opened.
    pub(crate) lock: Option<BridgeLiveness>,
    /// Whether it holds the record of a block that only that record leads to (macOS).
    pub(crate) names_a_block: bool,
}

/// Takes the lock in a state folder that could not be repaired, as the folder is. `None` while a bridge holds it.
pub(crate) fn lock_unrepaired(path: &Path) -> Option<Unrepaired> {
    let unlocked = |names_a_block| {
        Some(Unrepaired {
            lock: None,
            names_a_block,
        })
    };
    let not_told = |error: &(dyn std::error::Error + 'static)| {
        tracing::warn!(
            error,
            "could not tell whether a bridge runs in the service's state folder"
        );
    };
    let look = || -> io::Result<Option<Unrepaired>> {
        let folder = loop {
            let above = match path.parent().map(find).transpose()? {
                Some(Found::Folder(above)) => above,
                Some(Found::Unusable(_)) => {
                    // What a link there leads to is not the service's: a lock held in it would keep the network
                    // blocked. A block that only a record in it leads to is still told of.
                    let behind = find(path)?;
                    return Ok(unlocked(
                        matches!(behind, Found::Folder(folder) if platform::names_a_block(&folder)),
                    ));
                }
                Some(Found::Missing) | None => return Ok(unlocked(false)),
            };
            match find_in(&above, path)? {
                Some(Found::Folder(folder)) => break folder,
                Some(Found::Missing | Found::Unusable(_)) => return Ok(unlocked(false)),
                None => {}
            }
        };
        let lock = match BridgeLiveness::try_acquire_in(&folder) {
            Ok(Some(lock)) => Some(lock),
            Ok(None) => return Ok(None),
            Err(e) => {
                not_told(&e);
                None
            }
        };
        Ok(Some(Unrepaired {
            lock,
            names_a_block: platform::names_a_block(&folder),
        }))
    };
    platform::privileged(look).and_then(|found| found).unwrap_or_else(|e| {
        not_told(&e);
        unlocked(false)
    })
}

fn root_of(state_dir: &Path) -> Option<&Path> {
    (state_dir == service_state_dir()).then(|| state_dir.parent()).flatten()
}

// The repair ==========================================================================================================

fn with_privileges<R>(folder: FolderKind, f: impl FnOnce() -> Result<R, Reason>) -> Result<R, RepairError> {
    platform::privileged(f)
        .map_err(Reason::Privileges)
        .and_then(|done| done)
        .map_err(|reason| RepairError {
            folder,
            reason,
            repairs: Vec::new(),
        })
}

/// `repairs`, or the error that ended them.
fn with_repairs(settled: Result<(), RepairError>, repairs: Vec<Repair>) -> Result<Vec<Repair>, RepairError> {
    match settled {
        Ok(()) => Ok(repairs),
        Err(e) => Err(RepairError { repairs, ..e }),
    }
}

/// Repairs the folder at `path`, one around the state folder. No take has to touch a file in it, and it has no lock. Two
/// repairs at once do no harm: each sets an owner and permissions that are right for both.
fn settle_outer(path: &Path, kind: FolderKind, chown: bool, made_for: MadeFor) -> Result<Vec<Repair>, RepairError> {
    let mut repairs = Vec::new();
    let settled = with_privileges(kind, || loop {
        match judge(path, kind, None) {
            Judged::Right => return Ok(()),
            Judged::Missing => make_missing(path, kind, made_for)?,
            Judged::Unusable(Cause::Link) if chown => {
                if remove_link(path)? {
                    made(&mut repairs, Repair::LinkRemoved(kind));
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
                made(&mut repairs, Repair::Taken(kind, taken));
            }
        }
    });
    with_repairs(settled, repairs)
}

/// Repairs the folder at `path` as [`FolderKind::ServiceState`].
fn settle_state(path: &Path, chown: bool, busy: Busy, made_for: MadeFor) -> Result<Vec<Repair>, RepairError> {
    let kind = FolderKind::ServiceState;
    let mut repairs = Vec::new();
    let settled = with_privileges(kind, || loop {
        match judge(path, kind, None) {
            Judged::Right => return Ok(()),
            Judged::Missing => make_missing(path, kind, made_for)?,
            Judged::Unusable(Cause::Link) if chown => {
                if remove_link(path)? {
                    made(&mut repairs, Repair::LinkRemoved(kind));
                }
            }
            Judged::Unusable(cause) => return Err(refused(path, cause)),
            Judged::Wrong(mismatch, _) if !chown => return Err(refused_as_wrong(path, mismatch)),
            Judged::Wrong(mismatch, folder) => {
                let mut taken = Taken::nothing_yet(path, mismatch);
                let done = take(kind, None, &folder, &mut taken);
                match &done {
                    Ok(()) if taken.changed_nothing() => {}
                    Ok(()) => made(&mut repairs, Repair::Taken(kind, taken)),
                    // Logged when it was closed.
                    Err(_) if taken.folder_changed => repairs.push(Repair::Closed(kind, taken)),
                    Err(_) => {}
                }
                match done {
                    Err(Reason::InUse(_)) if busy == Busy::Wait => {
                        wait_until_free(&folder).map_err(|error| lock_failed(path, error))?;
                    }
                    done => done?,
                }
            }
        }
    });
    with_repairs(settled, repairs)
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
fn make_missing(path: &Path, kind: FolderKind, made_for: MadeFor) -> Result<(), Reason> {
    match make(path, kind, None, made_for) {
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
