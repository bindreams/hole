//! The state folder and the log folder of a bridge: whether each is as Hole makes one, making a missing one, and taking
//! one that is not. The rules are in `docs/contributing/architecture/privileged-folders.md` (section The bridge's own
//! folders).

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

use file_lock::Refused;
use hole_common::layout::FolderLock;
use hole_common::protocol::FolderRepair;
use util::dir::{Child, Dir, EntryKind, FileId, NotClosed, Refusal, Route};

use crate::liveness::{BridgeLiveness, NotLocked, LOCK_FILE_NAME};
use crate::state_layout::StateLayout;
use crate::unsafe_folders::{what_to_do, Cause, FolderError, UnsafeFolder};

pub(crate) mod files;
use files::OwnFile;
pub mod service;
use service::ServiceFolder;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as platform;

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
use windows as platform;
#[cfg(target_os = "windows")]
pub(crate) use windows::{lets_no_one_else_in, private_list};

/// The unix ids of the account the folders are for: `None` is this process's own. Windows has none.
type Owner = Option<(u32, u32)>;

/// What a folder of the bridge's is for. In the order in which one folder that is both is made or taken: the state
/// folder's rule is the stricter one, and a folder that meets it also meets the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FolderKind {
    State,
    Logs,
    /// One of the installed service's.
    Service(ServiceFolder),
}

/// How a wrong folder is taken.
enum WayOfTaking {
    /// Its owner and permissions are set, and nothing in it is touched: Hole has no file in it that a take changes.
    InPlace,
    /// With the lock before anything is changed.
    LockedFirst,
    /// With the lock before anything is changed, or, where only the closed folder lets this process make one, after that.
    LockedOrClosedFirst,
}

impl FolderKind {
    /// Whether other accounts may read the folder. None may change what is in it.
    fn others_may_read(self) -> bool {
        match self {
            FolderKind::State => false,
            FolderKind::Logs => true,
            FolderKind::Service(ServiceFolder::Root) => true,
            FolderKind::Service(ServiceFolder::State) => false,
            FolderKind::Service(ServiceFolder::Logs) => true,
        }
    }

    fn way_of_taking(self) -> WayOfTaking {
        match self {
            FolderKind::State => WayOfTaking::LockedOrClosedFirst,
            FolderKind::Logs => WayOfTaking::LockedOrClosedFirst,
            FolderKind::Service(ServiceFolder::Root) => WayOfTaking::InPlace,
            FolderKind::Service(ServiceFolder::State) => WayOfTaking::LockedFirst,
            FolderKind::Service(ServiceFolder::Logs) => WayOfTaking::InPlace,
        }
    }

    /// Whether nobody is there who chose the folder, reads what is wrong with it and can put it right. Then a link in its
    /// place is removed, the flags that keep a file from being changed (macOS) are taken off, and a [`Mismatch`] names
    /// no account: the lookup of a name can wait for another computer.
    fn is_unattended(self) -> bool {
        match self {
            FolderKind::State => false,
            FolderKind::Logs => false,
            FolderKind::Service(_) => true,
        }
    }

    /// How the folder is called in a text for a person.
    fn called(self) -> &'static str {
        match self {
            FolderKind::State => "the state folder",
            FolderKind::Logs => "the log folder",
            FolderKind::Service(folder) => folder.called(),
        }
    }
}

/// How a folder is owned and who may do what in it, now and as Hole makes it, in the system's own terms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    pub is: String,
    pub should: String,
    /// Whether an account Hole does not trust could change the folder or what is in it. Whoever owns a folder could: an
    /// owner can write a new access list.
    pub others_could_change: bool,
    /// Why the members of Administrators could not be listed, if an account that may be one was therefore not trusted.
    /// Windows only.
    pub administrators_unlisted: Option<FolderError>,
}

/// A folder that is not as Hole makes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrongFolder {
    pub path: PathBuf,
    pub mismatch: Mismatch,
}

/// Why the folders cannot be used, and what was done to them before that was known.
#[derive(Debug, thiserror::Error)]
#[error("the state and the log folder cannot be used")]
pub struct FoldersError {
    /// The folders that were taken.
    pub taken: Vec<Taken>,
    /// The folder whose take was cut off, with what was changed of it and in it by then. `None` if nothing was.
    pub begun: Option<Box<Taken>>,
    #[source]
    pub reason: Reason,
}

impl From<Reason> for FoldersError {
    /// Before anything was done.
    fn from(reason: Reason) -> Self {
        FoldersError {
            taken: Vec::new(),
            begun: None,
            reason,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Reason {
    #[error("the state or the log folder is not one Hole uses")]
    Refused {
        /// The folders `--chown-dirs` would take. Empty when it was given.
        wrong: Vec<WrongFolder>,
        /// The folders it does nothing about.
        unusable: Vec<UnsafeFolder>,
    },
    #[error("a bridge is running in a folder that is to be taken")]
    InUse(PathBuf),
    #[error("a folder, or a file in it, could not be taken")]
    NotTaken {
        path: PathBuf,
        #[source]
        error: io::Error,
    },
    #[error("a folder that was taken is still not one Hole uses")]
    StillWrong(Box<WrongFolder>),
    #[error("the owner and permissions of a folder that is to be taken could not be read")]
    Unreadable {
        path: PathBuf,
        #[source]
        error: FolderError,
    },
    #[error("the privileges to read and take any folder could not be enabled")]
    Privileges(#[source] io::Error),
    /// Its path leads to another folder than the one that was looked at, or to none.
    #[error("a folder was replaced after it was looked at")]
    Replaced(PathBuf),
}

impl FoldersError {
    /// What to tell the person: what was done, then why it ended and what they can do.
    pub fn instructions(&self) -> String {
        let taken = self.taken.iter().map(Taken::summary);
        let begun = self.begun.iter().map(|begun| begun.summary_of_a_part());
        let reason = match (&self.reason, &self.begun) {
            (Reason::InUse(path), Some(begun)) if begun.folder_changed => format!(
                "A bridge is running in {}. The command has been aborted. That bridge may have no access to its files \
                 now. End it and run the command again.",
                path.display()
            ),
            (reason, _) => reason.instructions(),
        };
        let told: Vec<String> = taken.chain(begun).chain([reason]).collect();
        told.join("\n")
    }
}

impl Reason {
    fn instructions(&self) -> String {
        match self {
            Reason::Refused { wrong, unusable } => refusal(wrong, unusable),
            Reason::InUse(path) => format!(
                "A bridge is running in {}. The command has been aborted. End that bridge and try again.",
                path.display()
            ),
            Reason::NotTaken { path, error } => format!(
                "Could not take ownership of {}: {error}. The command has been aborted.",
                path.display()
            ),
            Reason::StillWrong(wrong) => {
                let WrongFolder { path, mismatch } = &**wrong;
                let mut told = format!(
                    "{} is still {} instead of {}.",
                    path.display(),
                    mismatch.is,
                    mismatch.should
                );
                if let Some(error) = &mismatch.administrators_unlisted {
                    told.push_str(&format!(" {}", no_administrators(error)));
                }
                told.push_str(" The command has been aborted.");
                told
            }
            Reason::Unreadable { path, error } => format!(
                "Could not read who owns {} and who has access to it: {error}. The command has been aborted.",
                path.display()
            ),
            Reason::Privileges(error) => format!(
                "Could not enable the privileges this process needs to check its directories: {error}. The command \
                 has been aborted."
            ),
            Reason::Replaced(path) => format!(
                "{} was replaced after it was looked at. The command has been aborted.",
                path.display()
            ),
        }
    }
}

fn no_administrators(error: &FolderError) -> String {
    format!(
        "The members of the Administrators group could not be listed ({error}), so an account that may be one of them \
         counts as another account."
    )
}

fn refusal(wrong: &[WrongFolder], unusable: &[UnsafeFolder]) -> String {
    let mut told = String::new();
    if !wrong.is_empty() {
        told.push_str("The following directories have the wrong permissions:\n");
        for WrongFolder { path, mismatch } in wrong {
            told.push_str(&format!(
                "{}: {} instead of {}\n",
                path.display(),
                mismatch.is,
                mismatch.should
            ));
            if let Some(error) = &mismatch.administrators_unlisted {
                told.push_str(&format!("  {}\n", no_administrators(error)));
            }
        }
    }
    if !unusable.is_empty() {
        told.push_str("Hole cannot use the following directories:\n");
        told.push_str(&what_to_do(unusable));
        told.push('\n');
    }
    told.push_str("The command has been aborted for safety reasons.");
    if !wrong.is_empty() {
        told.push_str(" Use `--chown-dirs` to take ownership of the directories automatically.");
    }
    told
}

/// What taking a folder did, or has done so far.
#[derive(Debug, PartialEq, Eq)]
pub struct Taken {
    pub path: PathBuf,
    /// How the folder was owned and who could do what in it, in the words of a [`Mismatch`].
    pub was: String,
    /// The same, as it is now, or why that cannot be read.
    pub now: Result<String, FolderError>,
    /// [`Mismatch::administrators_unlisted`] of the folder as it was.
    pub administrators_unlisted: Option<FolderError>,
    /// [`Mismatch::others_could_change`] of the folder as it was.
    pub others_could_change: bool,
    /// Whether the folder's owner or permissions were set.
    pub folder_changed: bool,
    /// Whether the lock file was missing and was made.
    pub lock_file_made: bool,
    /// Hole's files that now belong to the folder's owner.
    pub files: Vec<String>,
    /// Crash records, and what was at the lock file's name and is none of Hole's, moved to another name, which nothing
    /// reads: the name each had, and the one it has.
    pub set_aside: Vec<(String, String)>,
    /// Hole's names that hold something else than a file with one name, and what it is.
    pub left: Vec<(String, String)>,
}

impl Taken {
    /// Of the folder `path`, before anything is done to it.
    fn nothing_yet(path: &Path, found: Mismatch) -> Taken {
        Taken {
            path: path.to_path_buf(),
            now: Ok(found.is.clone()),
            was: found.is,
            administrators_unlisted: found.administrators_unlisted,
            others_could_change: found.others_could_change,
            folder_changed: false,
            lock_file_made: false,
            files: Vec::new(),
            set_aside: Vec::new(),
            left: Vec::new(),
        }
    }

    /// What to tell the person, in full: what was changed, and what of Hole's was not.
    pub fn summary(&self) -> String {
        self.told("Took")
    }

    /// [`Self::summary`] of a take that was cut off.
    fn summary_of_a_part(&self) -> String {
        self.told("Began to take")
    }

    fn told(&self, did: &str) -> String {
        if !self.folder_changed {
            return format!("Left {} as it was.{}", self.path.display(), self.changes());
        }
        let now = match &self.now {
            Ok(now) => format!("and is now {now}"),
            Err(error) => format!("and what it is now cannot be read ({error})"),
        };
        format!(
            "{did} ownership of {}: it was {}, {now}.{}",
            self.path.display(),
            self.was,
            self.changes()
        )
    }

    /// Whether the folder is as it was and nothing in it was changed.
    fn changed_nothing(&self) -> bool {
        !self.folder_changed && !self.lock_file_made && self.files.is_empty() && self.set_aside.is_empty()
    }

    /// What was done to the files, a line for each kind of change, after what the look at the folder could not tell.
    fn changes(&self) -> String {
        let mut told = String::new();
        if let Some(error) = &self.administrators_unlisted {
            told.push_str(&format!("\n  {}", no_administrators(error)));
        }
        if self.lock_file_made && !self.files.iter().any(|name| name == LOCK_FILE_NAME) {
            told.push_str(&format!("\n  Made {LOCK_FILE_NAME} in it"));
        }
        if !self.files.is_empty() {
            told.push_str(&format!("\n  Took these files in it: {}", self.files.join(", ")));
        }
        if !self.set_aside.is_empty() {
            let renamed: Vec<String> = self
                .set_aside
                .iter()
                .map(|(from, to)| format!("{from} is now {to}"))
                .collect();
            told.push_str(&format!(
                "\n  Set aside these, which are not used: {}",
                renamed.join(", ")
            ));
        }
        if !self.left.is_empty() {
            let left: Vec<String> = self.left.iter().map(|(name, why)| format!("{name} ({why})")).collect();
            told.push_str(&format!("\n  Left these as they are: {}", left.join(", ")));
        }
        told
    }
}

/// A state folder that was judged right, open.
pub struct JudgedState {
    folder: Dir,
    path: PathBuf,
}

/// The lock of a state folder that was judged right and that its path leads to. Only [`JudgedState`] gives one.
pub struct JudgedLock(BridgeLiveness);

impl JudgedLock {
    pub(crate) fn layout_lock(&self) -> &FolderLock<StateLayout> {
        self.0.lock()
    }
}

impl JudgedState {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// For a bridge that a person runs. Waits while another one has the folder. `owner`: whose the files in it are.
    pub fn lock(&self, owner: Owner) -> Result<JudgedLock, Box<dyn std::error::Error + Send + Sync>> {
        self.lock_with(
            |folder| self.wait_for_the_lock(folder, owner),
            |replaced| replaced.into(),
        )
    }

    fn wait_for_the_lock(
        &self,
        folder: &Dir,
        owner: Owner,
    ) -> Result<BridgeLiveness, Box<dyn std::error::Error + Send + Sync>> {
        let locked = BridgeLiveness::acquire_in(folder, owner);
        Ok(locked.map_err(NotLocked::at(&self.path.join(LOCK_FILE_NAME)))?)
    }

    /// Takes the lock with `lock` in the open folder. `refused` makes the error if the path leads elsewhere by then.
    ///
    /// The state files are opened by path. While the lock is held it leads to the judged folder: Windows renames no
    /// folder that an open file is in, and on macOS only who may change the folder above can. Before that, a program that
    /// has the folder open can move it on Windows, so the path is looked up after the lock.
    fn lock_with<E>(
        &self,
        lock: impl FnOnce(&Dir) -> Result<BridgeLiveness, E>,
        refused: impl FnOnce(Reason) -> E,
    ) -> Result<JudgedLock, E> {
        let lock = lock(&self.folder)?;
        let is_the_judged_one = find(&self.path).and_then(|found| match found {
            Found::Folder(there) => Ok(FileId::of(there.file())? == FileId::of(self.folder.file())?),
            Found::Missing => Ok(false),
            Found::Unusable(_) => Ok(false),
        });
        match is_the_judged_one {
            Ok(true) => Ok(JudgedLock(lock)),
            Ok(false) => Err(refused(Reason::Replaced(self.path.clone()))),
            Err(e) => Err(refused(refused_as_unusable(&self.path, Cause::Unreadable(e.into())))),
        }
    }
}

/// What [`prepare`] did.
pub struct Prepared {
    pub state: JudgedState,
    /// The folders that were taken.
    pub taken: Vec<Taken>,
}

/// Makes sure that the state folder and the log folder of a bridge are as Hole makes them for `owner`.
///
/// All are looked at first. With `chown` a folder that is not right is taken in place: it and Hole's files in it, by
/// name, nothing else in it and nothing through a link. Without it, or when a folder is in a state nothing here changes
/// (a link, not a folder, one that cannot be read), every such folder is refused at once. Only then is a missing folder
/// made, with every missing one above it.
pub fn prepare(state: &Path, logs: &Path, owner: Owner, chown: bool) -> Result<Prepared, FoldersError> {
    // One folder that is both is judged by the stricter rule, which comes first.
    let folders = [(FolderKind::State, state), (FolderKind::Logs, logs)];
    platform::privileged(|| {
        let mut wrong = Vec::new();
        let mut wrong_ids = Vec::new();
        let mut unusable = Vec::new();
        for (n, &(kind, path)) in folders.iter().enumerate() {
            if folders[..n].iter().any(|&(_, earlier)| earlier == path) {
                continue;
            }
            match judge(None, path, kind, owner) {
                Judged::Right(_) | Judged::Missing => {}
                Judged::Wrong(mismatch, folder) => match FileId::of(folder.file()) {
                    Ok(id) if wrong_ids.contains(&id) => {}
                    Ok(id) => {
                        wrong_ids.push(id);
                        wrong.push(WrongFolder {
                            path: path.to_path_buf(),
                            mismatch,
                        });
                    }
                    Err(e) => unusable.push(unusable_folder(path, Cause::Unreadable(e.into()))),
                },
                Judged::Unusable(cause) => unusable.push(unusable_folder(path, cause)),
            }
        }
        if chown {
            wrong.clear();
        }
        if !wrong.is_empty() || !unusable.is_empty() {
            return Err(Reason::Refused { wrong, unusable }.into());
        }
        let may = match chown {
            true => May::Take,
            false => May::Make,
        };
        let mut taken = Vec::new();
        let mut judged = None;
        for (kind, path) in from_the_top(&folders)? {
            let mut begun = None;
            let mut changed = |change| match change {
                Change::Taken(done) => taken.push(done),
                Change::CutOff(part) => begun = Some(Box::new(part)),
                Change::LinkRemoved => unreachable!("only in the place of a folder of the service's"),
            };
            match settle(None, path, kind, owner, may, &mut changed) {
                Ok(folder) if kind == FolderKind::State => judged = Some(folder),
                Ok(_) => {}
                Err(reason) => return Err(FoldersError { taken, begun, reason }),
            }
        }
        let state = JudgedState {
            folder: judged.expect("the state folder is one of the two"),
            path: state.to_path_buf(),
        };
        Ok(Prepared { state, taken })
    })
    .map_err(Reason::Privileges)?
}

/// `folders` in the order they are made and taken in, each before one whose path goes through it: a folder is made by its
/// own rule only if it was not made on the way to another, and nobody can lead a path elsewhere in a folder that was
/// taken.
///
/// A missing folder that another's path goes through is the nearer one to what is there. One path to a folder can be
/// spelled in many ways, so no path is compared. Folders that are equal here keep their order.
fn from_the_top<'a>(folders: &[(FolderKind, &'a Path)]) -> Result<Vec<(FolderKind, &'a Path)>, Reason> {
    let mut routed = Vec::new();
    for &(kind, path) in folders {
        let route = Route::of(path).map_err(|e| Reason::Refused {
            wrong: Vec::new(),
            unusable: vec![unusable_folder(path, Cause::Unreadable(e.into()))],
        })?;
        routed.push((kind, path, route));
    }
    let there: Vec<FileId> = routed
        .iter()
        .filter(|(.., route)| route.missing == 0)
        .filter_map(|(.., route)| route.through.last().copied())
        .collect();
    routed.sort_by_cached_key(|(.., route)| {
        let own = there.iter().filter(|id| route.through.contains(id));
        (route.missing, own.count())
    });
    Ok(routed.into_iter().map(|(kind, path, _)| (kind, path)).collect())
}

fn unusable_folder(path: &Path, cause: Cause) -> UnsafeFolder {
    UnsafeFolder {
        path: path.to_path_buf(),
        causes: vec![cause],
    }
}

/// What may be done about a folder that is not as Hole makes it.
#[derive(Clone, Copy)]
enum May<'a> {
    Nothing,
    /// A missing one is made.
    Make,
    /// [`May::Make`], and a wrong one that no other account could change is used as it is.
    MakeOrTolerate,
    /// It is also taken, and one that is in use is an error.
    Take,
    /// [`May::Take`], but one that is in use is looked at again once this function returns.
    TakeWhenFree(&'a dyn Fn(&Dir) -> io::Result<()>),
}

impl May<'_> {
    fn make(self) -> bool {
        match self {
            May::Nothing => false,
            May::Make => true,
            May::MakeOrTolerate => true,
            May::Take => true,
            May::TakeWhenFree(_) => true,
        }
    }

    fn take(self) -> bool {
        match self {
            May::Nothing => false,
            May::Make => false,
            May::MakeOrTolerate => false,
            May::Take => true,
            May::TakeWhenFree(_) => true,
        }
    }

    fn tolerate(self) -> bool {
        match self {
            May::Nothing => false,
            May::Make => false,
            May::MakeOrTolerate => true,
            May::Take => false,
            May::TakeWhenFree(_) => false,
        }
    }
}

/// What was done about a folder that was not right.
#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    /// There was a link at the folder's name. It was removed; what it led to was not touched.
    LinkRemoved,
    Taken(Taken),
    /// The take ended with an error after it had changed something.
    CutOff(Taken),
}

/// Makes the folder at `path` right as far as it `may`, and returns it open once it can be used. `above` is the open folder
/// it is in, where that is known to be the right one: the folder is then opened and made in there, wherever the path leads
/// by now. `changed` is told what was done as soon as it is, whatever is returned.
fn settle(
    above: Option<&Dir>,
    path: &Path,
    kind: FolderKind,
    owner: Owner,
    may: May<'_>,
    changed: &mut dyn FnMut(Change),
) -> Result<Dir, Reason> {
    loop {
        match judge(above, path, kind, owner) {
            Judged::Right(folder) => return Ok(folder),
            Judged::Missing if may.make() => match make(above, path, kind, owner) {
                // Judged like one that was there: what a volume makes of a new folder is its own.
                Ok(()) => {}
                // Somebody took the name since the look: the next pass judges what is there.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(refused_as_unusable(path, Cause::NotMade(e.into()))),
            },
            Judged::Missing => {
                let not_allowed = io::Error::from(io::ErrorKind::PermissionDenied);
                return Err(refused_as_unusable(path, Cause::NotMade(not_allowed.into())));
            }
            Judged::Unusable(Cause::Link) if may.take() && kind.is_unattended() => {
                if remove_link(above, path)? {
                    changed(Change::LinkRemoved);
                }
            }
            Judged::Unusable(cause) => return Err(refused_as_unusable(path, cause)),
            Judged::Wrong(mismatch, folder) if may.take() => {
                let mut taken = Taken::nothing_yet(path, mismatch);
                let done = take(kind, owner, &folder, &mut taken);
                if !taken.changed_nothing() {
                    changed(match done {
                        Ok(()) => Change::Taken(taken),
                        Err(_) => Change::CutOff(taken),
                    });
                }
                match (done, may) {
                    (Err(Reason::InUse(_)), May::TakeWhenFree(wait)) => {
                        wait(&folder).map_err(|error| lock_failed(path, error))?;
                    }
                    (done, _) => done?,
                }
            }
            Judged::Wrong(mismatch, folder) if may.tolerate() && !mismatch.others_could_change => return Ok(folder),
            Judged::Wrong(mismatch, _) => return Err(refused_as_wrong(path, mismatch)),
        }
    }
}

/// Returns once no bridge holds the lock in `folder`. One can hold it again by then, so the caller looks again.
fn wait_until_free(folder: &Dir) -> io::Result<()> {
    match BridgeLiveness::acquire_in(folder, None) {
        Ok(free) => drop(free),
        // What is at the name now is no lock file, and the take moves that away.
        Err(e) if Refused::from_error(&e).is_some() => {}
        Err(e) => return Err(e),
    }
    Ok(())
}

/// Runs `f` with the folder `path` is in and its name there: `above`, or that folder opened with `open`.
fn in_the_folder_above<R>(
    above: Option<&Dir>,
    path: &Path,
    open: impl FnOnce(&Path) -> io::Result<Dir>,
    f: impl FnOnce(&Dir, &OsStr) -> io::Result<R>,
) -> io::Result<R> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::ErrorKind::NotFound.into());
    };
    match above {
        Some(above) => f(above, name),
        None => f(&open(parent)?, name),
    }
}

fn make(above: Option<&Dir>, path: &Path, kind: FolderKind, owner: Owner) -> io::Result<()> {
    let open = |parent: &Path| Dir::open(parent, true, owner);
    in_the_folder_above(above, path, open, |above, name| {
        platform::make(above, name, kind, owner)
    })
}

/// `false` if somebody was faster: nothing has the name.
fn remove_link(above: Option<&Dir>, path: &Path) -> Result<bool, Reason> {
    in_the_folder_above(above, path, Dir::open_to_take, |above, name| {
        platform::unfreeze_file(above, name)?;
        match above.unlink(name) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    })
    .map_err(|error| not_taken(path, error))
}

enum Judged {
    Right(Dir),
    Missing,
    Wrong(Mismatch, Dir),
    Unusable(Cause),
}

fn judge(above: Option<&Dir>, path: &Path, kind: FolderKind, owner: Owner) -> Judged {
    let judged = find_in(above, path).and_then(|found| {
        Ok(match found {
            Found::Missing => Judged::Missing,
            Found::Unusable(cause) => Judged::Unusable(cause),
            Found::Folder(folder) => match platform::mismatch(&folder, kind, owner)? {
                None => Judged::Right(folder),
                Some(mismatch) => Judged::Wrong(mismatch, folder),
            },
        })
    });
    judged.unwrap_or_else(|e| Judged::Unusable(Cause::Unreadable(e.into())))
}

/// What is at a folder's path.
pub(crate) enum Found {
    Folder(Dir),
    Missing,
    /// A link at the folder's own name, or something else that is not a folder.
    Unusable(Cause),
}

/// Opens the folder at `path`. A link at its name is not followed; one above it is, by the rule of [`util::dir`].
pub(crate) fn find(path: &Path) -> io::Result<Found> {
    find_in(None, path)
}

/// [`find`], in the open folder `above` if there is one.
fn find_in(above: Option<&Dir>, path: &Path) -> io::Result<Found> {
    if path.file_name().is_none() {
        return Dir::open_to_take(path).map(Found::Folder);
    }
    let child = in_the_folder_above(above, path, Dir::open_to_take, |above, name| above.child(name));
    match child {
        Ok(Child::Directory(folder)) => Ok(Found::Folder(folder)),
        Ok(Child::Missing) => Ok(Found::Missing),
        Ok(Child::Link) => Ok(Found::Unusable(Cause::Link)),
        Ok(Child::NotADirectory) => Ok(Found::Unusable(Cause::NotAFolder)),
        // The folder above.
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Found::Missing),
        Err(e) => Err(e),
    }
}

/// Takes `folder` if it is still wrong. It is closed to everyone else first, in a way that still counts as wrong, and
/// made right last: a take that is cut off is done again by the next one. `taken` says what was done, as it is done.
fn take(kind: FolderKind, owner: Owner, folder: &Dir, taken: &mut Taken) -> Result<(), Reason> {
    if kind.is_unattended() {
        platform::unfreeze(folder).map_err(|error| not_taken(&taken.path, error))?;
    }
    let lock = match kind.way_of_taking() {
        WayOfTaking::InPlace => return take_in_place(kind, owner, folder, taken),
        WayOfTaking::LockedFirst => Some(claim_a_lock_file(kind, folder, taken)?),
        WayOfTaking::LockedOrClosedFirst => match claim(folder, taken) {
            Err(Reason::NotTaken { error, .. })
                if error.kind() == io::ErrorKind::PermissionDenied && no_lock_can_be_made(&taken.path, folder)? =>
            {
                None
            }
            claimed => claimed?,
        },
    };
    take_locked(kind, owner, folder, lock, taken)
}

/// [`take`] of a folder in which nothing is touched. Two at once do no harm: each sets an owner and permissions that are
/// right for both.
fn take_in_place(kind: FolderKind, owner: Owner, folder: &Dir, taken: &mut Taken) -> Result<(), Reason> {
    let done = platform::open_up(folder, kind, owner).map_err(|error| not_taken(&taken.path, error));
    let left = platform::mismatch(folder, kind, owner).map_err(|error| unreadable(&taken.path, error));
    // A step can fail after one that closed the folder, and the next take does not find it open to others.
    let closed = |left: &Mismatch| taken.others_could_change && !left.others_could_change;
    taken.folder_changed = match &left {
        Ok(None) => true,
        Ok(Some(left)) => done.is_ok() || closed(left),
        Err(_) => done.is_ok(),
    };
    done?;
    match left? {
        None => Ok(()),
        Some(mismatch) => Err(still_wrong(&taken.path, mismatch)),
    }
}

/// Whether there is no lock file and this process may give itself the right to make one, which closing the folder does.
fn no_lock_can_be_made(path: &Path, folder: &Dir) -> Result<bool, Reason> {
    let missing = folder.kind_of(OsStr::new(LOCK_FILE_NAME)).map(|kind| kind.is_none());
    let may = missing.and_then(|missing| Ok(missing && platform::is_own(folder)?));
    may.map_err(|error| not_taken(path, error))
}

/// [`take`] with the lock, or with `None` where it can be had only in a closed folder.
fn take_locked(
    kind: FolderKind,
    owner: Owner,
    folder: &Dir,
    lock: Option<BridgeLiveness>,
    taken: &mut Taken,
) -> Result<(), Reason> {
    let look = |path: &Path| platform::mismatch(folder, kind, owner).map_err(|error| unreadable(path, error));
    // Another take can have ended, and a bridge can have run, since the folder was judged.
    let Some(found) = look(&taken.path)? else {
        return Ok(());
    };
    let should = found.should.clone();
    taken.was = found.is;
    taken.administrators_unlisted = found.administrators_unlisted;
    taken.others_could_change = found.others_could_change;
    // The lock is held until the folder is right: a bridge that starts in it meanwhile waits.
    let closed = close(kind, owner, folder, lock, taken);
    if taken.folder_changed {
        // Before anything else: the take after one that is cut off does not find the folder open to others.
        tracing::warn!("{}", closed_text(kind, taken));
    }
    let (_lock, done) = match closed {
        Ok(lock) => {
            let done = take_files(kind, owner, folder, taken)
                .and_then(|()| platform::open_up(folder, kind, owner).map_err(|error| not_taken(&taken.path, error)));
            (Some(lock), done)
        }
        Err(reason) => (None, Err(reason)),
    };
    let found = look(&taken.path);
    taken.now = match &found {
        Ok(None) => Ok(should),
        Ok(Some(mismatch)) => Ok(mismatch.is.clone()),
        Err(Reason::Unreadable { error, .. }) => Err(error.clone()),
        Err(_) => unreachable!("a look fails in one way"),
    };
    done?;
    match found? {
        None => Ok(()),
        Some(mismatch) => Err(still_wrong(&taken.path, mismatch)),
    }
}

/// What to log of a take that has closed the folder and not made it right yet.
fn closed_text(kind: FolderKind, taken: &Taken) -> String {
    let could = match taken.others_could_change {
        true => "could change",
        false => "had access to",
    };
    format!("Other accounts {could} {}. It is closed to them now.", kind.called())
}

fn not_taken(path: &Path, error: io::Error) -> Reason {
    Reason::NotTaken {
        path: path.to_path_buf(),
        error,
    }
}

fn unreadable(path: &Path, error: io::Error) -> Reason {
    Reason::Unreadable {
        path: path.to_path_buf(),
        error: error.into(),
    }
}

fn still_wrong(path: &Path, mismatch: Mismatch) -> Reason {
    let path = path.to_path_buf();
    Reason::StillWrong(Box::new(WrongFolder { path, mismatch }))
}

/// The refusal of a folder that is wrong and may not be taken.
fn refused_as_wrong(path: &Path, mismatch: Mismatch) -> Reason {
    let path = path.to_path_buf();
    Reason::Refused {
        wrong: vec![WrongFolder { path, mismatch }],
        unusable: Vec::new(),
    }
}

fn refused_as_unusable(path: &Path, cause: Cause) -> Reason {
    Reason::Refused {
        wrong: Vec::new(),
        unusable: vec![unusable_folder(path, cause)],
    }
}

fn lock_failed(path: &Path, error: io::Error) -> Reason {
    not_taken(&path.join(LOCK_FILE_NAME), error)
}

/// The lock a bridge holds on its state folder while it runs. A folder that is to be taken is locked whatever it is for:
/// it may be the state folder of another bridge. `None` if what is at the lock file's name is nothing a bridge locks.
fn claim(folder: &Dir, taken: &mut Taken) -> Result<Option<BridgeLiveness>, Reason> {
    match BridgeLiveness::try_acquire_in(folder) {
        Ok(Some(lock)) => {
            taken.lock_file_made |= lock.made_its_file();
            Ok(Some(lock))
        }
        Ok(None) => Err(Reason::InUse(taken.path.clone())),
        Err(e) if Refused::from_error(&e).is_some() => Ok(None),
        Err(e) => Err(lock_failed(&taken.path, e)),
    }
}

/// Closes `folder` to everyone else, and returns the lock on the file that then has the lock's name, a file of Hole's
/// alone that belongs to `owner`. Anything else at the name is moved away. On an error the folder stays closed: another
/// take may rely on that.
fn close(
    kind: FolderKind,
    owner: Owner,
    folder: &Dir,
    mut lock: Option<BridgeLiveness>,
    taken: &mut Taken,
) -> Result<BridgeLiveness, Reason> {
    let name = OsStr::new(LOCK_FILE_NAME);
    let path = taken.path.clone();
    let failed = |error| lock_failed(&path, error);
    match platform::close(folder) {
        Ok(()) => taken.folder_changed = true,
        Err(NotClosed { changed, error }) => {
            taken.folder_changed = changed;
            return Err(not_taken(&path, error));
        }
    }
    loop {
        // Until the folder was closed, another file could be put in the place of the locked one.
        let held = match lock.take() {
            Some(held) if held.is_in_place().map_err(failed)? => Some(held),
            Some(_) | None => claim(folder, taken)?,
        };
        let held = match held {
            Some(held) => match platform::take_file(folder, name, owner, 0o600) {
                Ok(()) => {
                    taken.files.push(LOCK_FILE_NAME.to_owned());
                    return Ok(held);
                }
                Err(e) if Refusal::from_error(&e).is_some() => Some(held),
                Err(e) => return Err(failed(e)),
            },
            None => None,
        };
        lock = platform::while_renamed(held, || {
            move_lock_file_away(kind, folder, taken)?;
            claim(folder, taken)
        })?;
    }
}

/// [`claim`], with what is at the lock file's name and is nothing a bridge locks moved away first.
fn claim_a_lock_file(kind: FolderKind, folder: &Dir, taken: &mut Taken) -> Result<BridgeLiveness, Reason> {
    loop {
        let name = OsStr::new(LOCK_FILE_NAME);
        // One that stays frozen cannot be opened for the lock.
        let can_be_locked = match kind.is_unattended() {
            true => platform::unfreeze_file(folder, name).map_err(|error| lock_failed(&taken.path, error))?,
            false => true,
        };
        if can_be_locked {
            if let Some(lock) = claim(folder, taken)? {
                return Ok(lock);
            }
        }
        move_lock_file_away(kind, folder, taken)?;
    }
}

fn move_lock_file_away(kind: FolderKind, folder: &Dir, taken: &mut Taken) -> Result<(), Reason> {
    match rename_aside(kind, folder, OsStr::new(LOCK_FILE_NAME)) {
        Ok(Some(aside)) => taken.set_aside.push((LOCK_FILE_NAME.to_owned(), aside)),
        Ok(None) => {}
        // Windows renames no file that is locked, and by now a bridge can have locked this one.
        Err(error) => {
            return Err(match claim(folder, taken) {
                Err(in_use @ Reason::InUse(_)) => in_use,
                _ => lock_failed(&taken.path, error),
            })
        }
    }
    Ok(())
}

/// Moves `name` to a name that nothing reads, and returns that name. `None` if it is not there.
fn rename_aside(kind: FolderKind, folder: &Dir, name: &OsStr) -> io::Result<Option<String>> {
    let free = |n| files::aside_name(name, n);
    let aside = match kind.is_unattended() {
        true => platform::rename_frozen_to_free(folder, name, free)?,
        false => folder.rename_to_free(name, free)?,
    };
    Ok(aside.map(|aside| aside.to_string_lossy().into_owned()))
}

/// Takes every file of Hole's in `folder` but the lock, which [`close`] took.
fn take_files(kind: FolderKind, owner: Owner, folder: &Dir, taken: &mut Taken) -> Result<(), Reason> {
    let path = taken.path.clone();
    let mut take = |name: &OsStr, file| {
        let done = match file {
            OwnFile::CrashRecord => {
                set_aside(kind, folder, name, taken).and_then(|()| platform::replace_crash_record(folder, name, owner))
            }
            OwnFile::Setting => take_file(kind, folder, name, owner, 0o600, taken),
            OwnFile::Log => take_file(kind, folder, name, owner, 0o644, taken),
        };
        done.map_err(|error| not_taken(&path.join(name), error))
    };
    for (name, file) in files::fixed(kind) {
        take(OsStr::new(name), file)?;
    }
    let mut names = folder
        .reader()
        .and_then(|reader| reader.names())
        .map_err(|error| not_taken(&path, error))?;
    names.sort();
    for name in names {
        if let Some(file) = files::numbered(kind, &name) {
            take(&name, file)?;
        }
    }
    Ok(())
}

fn take_file(
    kind: FolderKind,
    folder: &Dir,
    name: &OsStr,
    owner: Owner,
    mode: u32,
    taken: &mut Taken,
) -> io::Result<()> {
    if kind.is_unattended() {
        platform::unfreeze_file(folder, name)?;
    }
    let shown = name.to_string_lossy().into_owned();
    match platform::take_file(folder, name, owner, mode) {
        Ok(()) => taken.files.push(shown),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => match Refusal::from_error(&e) {
            Some(refusal) => taken.left.push((shown, refusal.to_string())),
            None => return Err(e),
        },
    }
    Ok(())
}

/// Moves the crash record `name` to a name that nothing reads. One that cannot be moved is left if it is no file: the
/// bridge reads nothing else at the name.
fn set_aside(kind: FolderKind, folder: &Dir, name: &OsStr, taken: &mut Taken) -> io::Result<()> {
    let shown = name.to_string_lossy().into_owned();
    let error = match rename_aside(kind, folder, name) {
        Ok(None) => return Ok(()),
        Ok(Some(aside)) => {
            taken.set_aside.push((shown, aside));
            return Ok(());
        }
        Err(e) => e,
    };
    let what = match folder.kind_of(name) {
        Ok(Some(EntryKind::Symlink)) => Refusal::Symlink,
        Ok(Some(EntryKind::Directory)) => Refusal::NotRegular,
        Ok(Some(EntryKind::Other)) => Refusal::NotRegular,
        Ok(Some(EntryKind::File)) | Ok(None) | Err(_) => return Err(error),
    };
    taken
        .left
        .push((shown, format!("{what}, and it could not be renamed: {error}")));
    Ok(())
}

#[cfg(test)]
#[path = "own_folders_e2e_tests.rs"]
mod own_folders_e2e_tests;
#[cfg(test)]
#[path = "own_folders_tests.rs"]
pub(crate) mod own_folders_tests;
