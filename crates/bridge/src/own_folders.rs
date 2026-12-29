//! The state folder and the log folder of a bridge: whether each is as Hole makes one, making a missing one, and taking
//! one that is not. The rules are in `docs/contributing/architecture/privileged-folders.md` (section The bridge's own
//! folders).

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

use file_lock::Refused;
use hole_common::protocol::FolderRepair;
use util::dir::{Dir, EntryKind, FileId, NotClosed, ReadDir, Refusal, Route};

use crate::liveness::{BridgeLiveness, LOCK_FILE_NAME};
use crate::unsafe_folders::{what_to_do, Cause, FolderError, UnsafeFolder};

pub(crate) mod files;
use files::OwnFile;
pub(crate) mod notes;
pub mod service;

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
    /// The state folder of the installed service.
    ServiceState,
    /// The log folder of the installed service.
    ServiceLogs,
    /// The folder the installed service's state folder is in.
    ServiceRoot,
}

impl FolderKind {
    /// Whether other accounts may read the folder. None may change what is in it.
    fn others_may_read(self) -> bool {
        match self {
            FolderKind::State => false,
            FolderKind::Logs => true,
            FolderKind::ServiceState => false,
            FolderKind::ServiceLogs => true,
            FolderKind::ServiceRoot => true,
        }
    }

    /// Whether a [`Mismatch`] names the accounts, for a person who reads it in a terminal. Nobody reads one of the
    /// service's folders, and a lookup of a name can wait for another computer.
    fn names_accounts(self) -> bool {
        match self {
            FolderKind::State => true,
            FolderKind::Logs => true,
            FolderKind::ServiceState => false,
            FolderKind::ServiceLogs => false,
            FolderKind::ServiceRoot => false,
        }
    }

    /// Whether a take leaves a note of what it closed ([`notes`]), for the service to tell.
    fn gets_a_note(self) -> bool {
        match self {
            FolderKind::State => false,
            FolderKind::Logs => false,
            FolderKind::ServiceState => true,
            FolderKind::ServiceLogs => false,
            FolderKind::ServiceRoot => false,
        }
    }

    /// Whether a take has the lock before it changes anything, so that no two act at once. By hand two at once are a
    /// stated limit; the service, the install and the commands that release the covers can meet.
    fn is_locked_first(self) -> bool {
        match self {
            FolderKind::State => false,
            FolderKind::Logs => false,
            FolderKind::ServiceState => true,
            FolderKind::ServiceLogs => false,
            FolderKind::ServiceRoot => false,
        }
    }

    /// Whether a take also takes off the flags that keep a file from being changed (macOS). By hand they stay: a person
    /// set them, and is there to be told.
    fn is_unfrozen(self) -> bool {
        match self {
            FolderKind::State => false,
            FolderKind::Logs => false,
            FolderKind::ServiceState => true,
            FolderKind::ServiceLogs => true,
            FolderKind::ServiceRoot => true,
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

    /// What `Status` says of the take: only that a folder others could change was closed.
    fn to_report(&self) -> FolderRepair {
        match self.others_could_change {
            true => FolderRepair::Permissions,
            false => FolderRepair::None,
        }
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

/// Makes sure that each folder is as Hole makes it for `owner`, and returns what was taken.
///
/// All are looked at first. With `chown` a folder that is not right is taken in place: it and Hole's files in it, by
/// name, nothing else in it and nothing through a link. Without it, or when a folder is in a state nothing here changes
/// (a link, not a folder, one that cannot be read), every such folder is refused at once. Only then is a missing folder
/// made, with every missing one above it.
pub fn prepare(folders: &[(FolderKind, &Path)], owner: Owner, chown: bool) -> Result<Vec<Taken>, FoldersError> {
    let mut folders: Vec<(FolderKind, &Path)> = folders.to_vec();
    // One folder that is both is judged by the stricter rule.
    folders.sort_by_key(|&(kind, _)| kind);
    platform::privileged(|| {
        let mut wrong = Vec::new();
        let mut wrong_ids = Vec::new();
        let mut unusable = Vec::new();
        for (n, &(kind, path)) in folders.iter().enumerate() {
            if folders[..n].iter().any(|&(_, earlier)| earlier == path) {
                continue;
            }
            match judge(path, kind, owner) {
                Judged::Right | Judged::Missing => {}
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
        let mut taken = Vec::new();
        for (kind, path) in from_the_top(&folders)? {
            let mut begun = None;
            match settle(path, kind, owner, chown, &mut begun) {
                Ok(()) => taken.extend(begun),
                Err(reason) => {
                    let begun = begun.map(Box::new);
                    return Err(FoldersError { taken, begun, reason });
                }
            }
        }
        Ok(taken)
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

/// Makes or takes the folder, whichever it needs by now. What a take did is in `taken`, whatever is returned.
fn settle(path: &Path, kind: FolderKind, owner: Owner, chown: bool, taken: &mut Option<Taken>) -> Result<(), Reason> {
    let refused = |cause| Reason::Refused {
        wrong: Vec::new(),
        unusable: vec![unusable_folder(path, cause)],
    };
    loop {
        match judge(path, kind, owner) {
            Judged::Right => return Ok(()),
            Judged::Missing => match make(path, kind, owner) {
                // Judged like one that was there: what a volume makes of a new folder is its own.
                Ok(()) => {}
                // Somebody took the name since the look: the next pass judges what is there.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(refused(Cause::NotMade(e.into()))),
            },
            Judged::Wrong(mismatch, folder) if chown => {
                let begun = taken.insert(Taken::nothing_yet(path, mismatch));
                let done = take(kind, owner, &folder, FolderRepair::None, begun);
                if begun.changed_nothing() {
                    *taken = None;
                }
                return done;
            }
            Judged::Wrong(mismatch, _) => return Err(refused_as_wrong(path, mismatch)),
            Judged::Unusable(cause) => return Err(refused(cause)),
        }
    }
}

fn make(path: &Path, kind: FolderKind, owner: Owner) -> io::Result<()> {
    let (Some(above), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::ErrorKind::NotFound.into());
    };
    platform::make(&Dir::open(above, true, owner)?, name, kind, owner)
}

enum Judged {
    Right,
    Missing,
    Wrong(Mismatch, Dir),
    Unusable(Cause),
}

fn judge(path: &Path, kind: FolderKind, owner: Owner) -> Judged {
    let judged = find(path).and_then(|found| {
        Ok(match found {
            Found::Missing => Judged::Missing,
            Found::Unusable(cause) => Judged::Unusable(cause),
            Found::Folder(folder) => match platform::mismatch(&folder, kind, owner)? {
                None => Judged::Right,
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
    // By its name in the folder above first: the open below follows a link its owner made.
    if let (Some(above), Some(name)) = (path.parent(), path.file_name()) {
        let above = match ReadDir::open(above) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Found::Missing),
            opened => opened?,
        };
        match above.kind_of(name)? {
            None => return Ok(Found::Missing),
            Some(EntryKind::Symlink) => return Ok(Found::Unusable(Cause::Link)),
            Some(EntryKind::File | EntryKind::Other) => return Ok(Found::Unusable(Cause::NotAFolder)),
            Some(EntryKind::Directory) => {}
        }
    }
    match Dir::open_to_take(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Found::Missing),
        opened => opened.map(Found::Folder),
    }
}

/// Takes `folder` if it is still wrong. It is closed to everyone else first, in a way that still counts as wrong, and
/// made right last: a take that is cut off is done again by the next one. `taken` says what was done, as it is done.
/// `earlier` is what the service has to tell of other folders, for the note a take leaves.
fn take(kind: FolderKind, owner: Owner, folder: &Dir, earlier: FolderRepair, taken: &mut Taken) -> Result<(), Reason> {
    if kind.is_unfrozen() {
        platform::unfreeze(folder).map_err(|error| not_taken(&taken.path, error))?;
    }
    if kind.is_locked_first() {
        let Some(_only) = platform::only_take(folder).map_err(|error| not_taken(&taken.path, error))? else {
            return Err(Reason::InUse(taken.path.clone()));
        };
        let lock = claim_a_lock_file(kind, folder, taken)?;
        return take_locked(kind, owner, folder, Some(lock), earlier, taken);
    }
    let lock = match claim(folder, taken) {
        Err(Reason::NotTaken { error, .. })
            if error.kind() == io::ErrorKind::PermissionDenied && no_lock_can_be_made(&taken.path, folder)? =>
        {
            None
        }
        claimed => claimed?,
    };
    take_locked(kind, owner, folder, lock, earlier, taken)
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
    earlier: FolderRepair,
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
    let (_lock, done) = match close(kind, owner, folder, lock, taken) {
        Ok(lock) => {
            let done = settle_notes(kind, owner, folder, earlier, taken)
                .and_then(|()| take_files(kind, owner, folder, taken))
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

/// Leaves the notes in the closed `folder` as the next service is to find them, before anything else in it is touched: a
/// take that is cut off does not find the folder open to others again. Those of a folder others could change are not
/// Hole's, and are moved away.
fn settle_notes(
    kind: FolderKind,
    owner: Owner,
    folder: &Dir,
    earlier: FolderRepair,
    taken: &mut Taken,
) -> Result<(), Reason> {
    let path = taken.path.clone();
    for (name, _) in files::fixed(kind).filter(|(_, file)| *file == OwnFile::Note) {
        let name = OsStr::new(name);
        let done = match taken.others_could_change {
            true => set_aside(kind, folder, name, taken),
            false => take_file(kind, folder, name, owner, 0o600, taken),
        };
        done.map_err(|error| not_taken(&path.join(name), error))?;
    }
    if !kind.gets_a_note() {
        return Ok(());
    }
    let left = notes::leave(folder, notes::worse(earlier, taken.to_report()))
        .map_err(io::Error::other)
        .and_then(|name| match name {
            Some(name) => platform::take_file(folder, OsStr::new(name), owner, 0o600),
            None => Ok(()),
        });
    if let Err(e) = left {
        tracing::warn!(
            error = &e as &dyn std::error::Error,
            "could not leave the note of a repair for the next start"
        );
    }
    Ok(())
}

/// [`claim`], with what is at the lock file's name and is nothing a bridge locks moved away first.
fn claim_a_lock_file(kind: FolderKind, folder: &Dir, taken: &mut Taken) -> Result<BridgeLiveness, Reason> {
    loop {
        let name = OsStr::new(LOCK_FILE_NAME);
        // One that stays frozen cannot be opened for the lock.
        let can_be_locked = match kind.is_unfrozen() {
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
        // Windows renames no file that is locked, and by now another take can have locked this one.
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
    let aside = match kind.is_unfrozen() {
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
            // By `settle_notes`.
            OwnFile::Note => Ok(()),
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
    if kind.is_unfrozen() {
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
