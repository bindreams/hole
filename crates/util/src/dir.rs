//! A directory opened through handles, following a link only where that is safe, and file operations relative to it.
//!
//! A state directory can sit under the interactive user's profile while a
//! privileged process writes to it, so every component of its path is the user's
//! to replace. A path call (`create_dir_all`, `chown`, `rename`) re-resolves the
//! whole path each time, so a component swapped for a symlink between two calls
//! sends the next one anywhere. [`Dir`] resolves the path once, judging every
//! link it meets, and then every operation names a file by its
//! single name *inside the handle*: there is no path left to swap.
//!
//! # Resolution
//!
//! [`Dir::open`] starts at the root (or the current directory) and opens one
//! component at a time relative to the handle it already holds.
//!
//! - Unix: `openat(O_DIRECTORY | O_NOFOLLOW)` per component, with `mkdirat` for a
//!   missing one when asked. Every component is opened for lookup only (Linux
//!   `O_PATH`, macOS `O_SEARCH`), so a directory the caller can search but not
//!   read (`0o311`) is on a usable path; the final directory is then reopened
//!   readable through the handle in hand, for `fchown`, `fchmod` and `fsync`.
//!   Needs Linux 2.6.39 (`O_PATH`) or macOS 10.10. There is no
//!   whole-path no-follow flag in use (`openat2(RESOLVE_NO_SYMLINKS)` is Linux
//!   5.6, `O_NOFOLLOW_ANY` macOS 10.15), so one code path serves every version.
//! - Windows: `NtCreateFile` relative to the parent handle with
//!   `FILE_OPEN_REPARSE_POINT`, which opens a symlink, junction or mount point as
//!   itself so it can be judged and read (`FSCTL_GET_REPARSE_POINT`). Present in
//!   every NT version; any other kind of reparse point is refused.
//!
//! A link is followed under the ownership-transition rule (see `trail`): the walk
//! never moves from a folder an unprivileged user owns into one somebody else
//! owns. Links the system owns (unix: root; Windows: SYSTEM, Administrators,
//! TrustedInstaller) stay trusted, which keeps macOS's `/var`, `/tmp` and `/etc`
//! (and with them `temp_dir()`) working; a user's link to a folder that user owns
//! is followed (a profile moved to another disk); a user's link to a folder the
//! system or another account owns is refused. The walk follows at most as many
//! links as the OS itself does in one path (`MAX_LINKS`), which also refuses a
//! loop; a link met again after its target was walked counts again (`Trail`'s
//! `followed`). A folder it makes below a user's link is given to that user, and
//! any other it makes to the `owner` it was given. The final name of a file operation is never followed. The rule, the bound and the
//! hand-over are in `docs/contributing/architecture/privileged-folders.md`.
//!
//! Given an `owner` (unix ids), the final directory must be owned by it or by
//! this process; any other owner is refused. Windows has no unix ids and does not
//! check.
//!
//! A directory only read from is a [`ReadDir`]: the same walk, no write methods.
//!
//! The refusals are an `InvalidData` [`io::Error`] holding a [`Refusal`]; they
//! carry no path.
//!
//! # Operations
//!
//! [`ReadDir::read`], [`Dir::open_file`], [`Dir::link`], [`Dir::rename`],
//! [`Dir::rename_noreplace`] and [`Dir::unlink`] take single names, and none
//! follows a symlink at the name: a link is renamed, linked or removed as
//! itself, and reading or appending through one is an error. [`Dir::stage`]
//! writes a complete temp file that [`Staged::publish`] renames over a name or
//! [`Staged::claim`] renames to a free one; [`Dir::write_atomic`] is the two in one.
//! On Windows a file that is read or appended shares everything with other
//! handles, delete included, and a replace or an unlink has POSIX semantics where
//! the volume has them (Windows 10 1607, NTFS), so an open reader neither blocks
//! it nor keeps the old name alive.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

mod read_dir;
mod trail;

#[cfg(any(test, feature = "test-support"))]
pub mod testing;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as platform;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as platform;

#[cfg(unix)]
pub use platform::access_list;
pub use platform::Caller;
#[cfg(windows)]
pub use platform::{is_deleted, nt_status, with_file_privileges, ADMINISTRATORS, SYSTEM, SYSTEM_ACCOUNTS};
pub use read_dir::ReadDir;

/// The file at `path` as the system resolves it, every link followed, open to read. Anything but a regular file on a
/// disk is refused ([`Refusal::NotRegular`], or the system's own error), and a FIFO is not waited for.
///
/// For a path that is an unprivileged caller's choice and carries no trust: only what was opened is checked, and the
/// reader verifies its content (a signature, an identity). A file whose place matters is opened through [`Dir`] or
/// [`ReadDir`].
pub fn open_regular(path: &Path) -> io::Result<File> {
    platform::open_regular(path)
}

/// Why a path was not opened as a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A link (Windows: reparse point) in the path that the ownership-transition rule does not let the walk follow,
    /// a link that is not one the walk can read, or more links than the OS follows in a path.
    Symlink,
    /// A component that exists and is not a directory.
    NotDirectory,
    /// The final directory is owned by neither the expected owner nor this process.
    #[cfg(unix)]
    ForeignOwner { uid: u32 },
    /// A file that is read or whose owner is asked for where it is not a regular file (a link, a FIFO, a device).
    NotRegular,
    /// A file that is read and belongs to another account: neither the reader's, nor the folder's owner's, nor the
    /// system's.
    ForeignFile,
    /// A file of the system's that is read and has more than one name (a hard link a user planted). Also any file whose
    /// owner is asked for that has.
    SecondName,
}

impl Refusal {
    /// The refusal inside `err`, or `None` if `err` is not one.
    pub fn from_error(err: &io::Error) -> Option<&Refusal> {
        err.get_ref()?.downcast_ref()
    }

    pub(crate) fn into_io_error(self) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, self)
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Symlink => f.write_str("a name in the path is a symbolic link"),
            Refusal::NotDirectory => f.write_str("a component of the path is not a directory"),
            #[cfg(unix)]
            Refusal::ForeignOwner { uid } => write!(f, "the directory is owned by uid {uid}"),
            Refusal::NotRegular => f.write_str("the file is not a regular file"),
            Refusal::ForeignFile => f.write_str("the file belongs to another account"),
            Refusal::SecondName => f.write_str("the file has a second name, which has to be removed"),
        }
    }
}

impl std::error::Error for Refusal {}

/// How [`Dir::open_file`] opens a name. Except for `Read` and `Execute`, a Windows open of a name whose file is
/// delete-pending is `PermissionDenied`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenFile {
    /// Create the file; `AlreadyExists` if the name is taken, by anything. Never follows a symlink.
    /// Unix: created with `mode` (before the umask); Windows ignores it.
    CreateNew { mode: u32 },
    /// Open what is there, `NotFound` if nothing. A symlink (Windows: reparse point) is opened as itself, not followed.
    Existing,
    /// Open what is there to read, `NotFound` if nothing. Windows: also `NotFound` for a file being deleted or just
    /// deleted whose name is still taken. A symlink is [`Refusal::Symlink`] and anything else that is not a regular
    /// file (a FIFO on unix) is [`Refusal::NotRegular`]; a FIFO is never waited for. Shares everything with other
    /// handles, delete included, so a replace of the file does not wait for the reader.
    Read,
    /// Open what is there with the right to execute it and none to read or change it. Otherwise as [`Self::Read`].
    #[cfg(windows)]
    Execute,
    /// Open what is there to append to, `NotFound` if nothing: it does not create the file, so that the caller
    /// knows whether it made it. A symlink is [`Refusal::Symlink`], never followed. Shares everything with other
    /// handles, delete included, so a reader or a rename of the name does not wait for the writer. A FIFO is opened
    /// without blocking (unix), which fails while nothing reads it.
    Append,
    /// Create the file to append to; `AlreadyExists` if the name is taken, by anything. Never follows a symlink.
    /// Unix: created with `mode` (before the umask); Windows ignores it. Shares as [`Self::Append`].
    CreateAppend { mode: u32 },
}

impl OpenFile {
    /// What the open refuses to hold, given `kind`, which reads what it opened. Only a read, an execute and an append
    /// refuse anything: a create makes the file it holds, and `Existing` hands its caller whatever is at the name.
    /// `kind` is called only by the variants whose answer depends on it, so a create never fails on a look it does
    /// not need.
    pub(crate) fn refusal_of(self, kind: impl FnOnce() -> io::Result<EntryKind>) -> io::Result<Option<Refusal>> {
        Ok(match self {
            OpenFile::Read => match kind()? {
                EntryKind::Symlink => Some(Refusal::Symlink),
                EntryKind::Directory => Some(Refusal::NotRegular),
                EntryKind::Other => Some(Refusal::NotRegular),
                EntryKind::File => None,
            },
            #[cfg(windows)]
            OpenFile::Execute => match kind()? {
                EntryKind::Symlink => Some(Refusal::Symlink),
                EntryKind::Directory => Some(Refusal::NotRegular),
                EntryKind::Other => Some(Refusal::NotRegular),
                EntryKind::File => None,
            },
            OpenFile::Append => match kind()? {
                EntryKind::Symlink => Some(Refusal::Symlink),
                EntryKind::Directory => None,
                EntryKind::Other => None,
                EntryKind::File => None,
            },
            OpenFile::CreateNew { .. } => None,
            OpenFile::Existing => None,
            OpenFile::CreateAppend { .. } => None,
        })
    }

    /// Whether the file a `O_NOFOLLOW` open holds still needs [`Self::refusal_of`]: that open already refused a
    /// symlink, so only a variant that refuses another kind does.
    #[cfg(unix)]
    pub(crate) fn looks_after_a_nofollow_open(self) -> bool {
        [EntryKind::Directory, EntryKind::Other]
            .into_iter()
            .any(|kind| matches!(self.refusal_of(|| Ok(kind)), Ok(Some(_))))
    }

    /// Whether a name whose file is gone or going (Windows: deleted but still held open) reads as `NotFound`. Only a
    /// read and an execute ask about the file; every other open asks about the name, which a file going away still
    /// takes.
    #[cfg(windows)]
    pub(crate) fn gone_is_not_found(self) -> bool {
        match self {
            OpenFile::Read => true,
            OpenFile::Execute => true,
            OpenFile::CreateNew { .. } => false,
            OpenFile::Existing => false,
            OpenFile::Append => false,
            OpenFile::CreateAppend { .. } => false,
        }
    }

    /// Whether the caller names the access rights (Windows). A variant that uses the handle itself fixes its own,
    /// which include `FILE_READ_ATTRIBUTES` for the `Execute` and `Append` looks and `append_own_file_with`'s ownership
    /// check.
    #[cfg(windows)]
    pub(crate) fn takes_caller_rights(self) -> bool {
        match self {
            OpenFile::CreateNew { .. } => true,
            OpenFile::Existing => true,
            OpenFile::Read => false,
            OpenFile::Execute => false,
            OpenFile::Append => false,
            OpenFile::CreateAppend { .. } => false,
        }
    }
}

/// What a name in a [`Dir`] is, not following a symlink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// A symlink (Windows: any reparse point).
    Symlink,
    Directory,
    /// A regular file.
    File,
    /// A FIFO, socket or device.
    Other,
}

/// What [`Dir::child`] found.
pub enum Child {
    Directory(Dir),
    Missing,
    /// A symlink or junction.
    Link,
    /// Something else that is not a directory.
    NotADirectory,
}

/// Which file a name or an open handle denotes: equal when both are the same file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileId(platform::FileId);

impl FileId {
    /// The file `file` is open on.
    pub fn of(file: &File) -> io::Result<FileId> {
        platform::file_id(file).map(FileId)
    }
}

/// How a path leads to its folder, every link resolved as [`Dir::open`] does. A path that goes out of a missing folder by
/// `..` has no route: an open would make that folder on the way.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Route {
    /// The folders that are there and that the path goes through, the one it ends at included.
    pub through: Vec<FileId>,
    /// How many folders [`Dir::open`] would make for it.
    pub missing: usize,
}

impl Route {
    pub fn of(path: &Path) -> io::Result<Route> {
        platform::route_of(path)
    }
}

fn left_a_missing_folder() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        "the path leads out of a folder that is not there",
    )
}

/// Why a directory could not be closed to others, and whether it was changed before that was known.
#[derive(Debug, thiserror::Error)]
#[error("the directory could not be closed to other accounts")]
pub struct NotClosed {
    pub changed: bool,
    #[source]
    pub error: io::Error,
}

/// An open directory to write in. Every operation takes a single file name inside it; what only reads is a
/// [`ReadDir`], which has no write methods on any platform.
pub struct Dir {
    file: File,
}

impl Dir {
    /// Opens the directory at `path`, following a link only under the ownership-transition rule (module doc).
    /// With `create`, a missing component is created relative to its parent's handle (unix: mode
    /// `0o777` before the umask, as `create_dir_all`) and given to `owner` before the next one is made in it.
    /// `owner`: see the module doc.
    pub fn open(path: &Path, create: bool, owner: Option<(u32, u32)>) -> io::Result<Dir> {
        Self::open_as(path, create, owner, platform::caller()?)
    }

    /// [`Self::open`] as `caller`; the seam lets a test claim to be another user.
    #[doc(hidden)]
    pub fn open_as(path: &Path, create: bool, owner: Option<(u32, u32)>, caller: Caller) -> io::Result<Dir> {
        platform::open_dir(path, create, owner, caller).map(|file| Dir { file })
    }

    /// [`Self::open`] of a directory that is there, whether or not this process may add to it: for a caller that will
    /// give itself that right. Only Windows asks for it at the open.
    pub fn open_to_take(path: &Path) -> io::Result<Dir> {
        #[cfg(windows)]
        return platform::open_dir_read(path).map(|file| Dir { file });
        #[cfg(unix)]
        return Self::open(path, false, None);
    }

    /// Opens the directory `name` here, as [`Self::open_to_take`] does. What the name denotes is opened itself: no link is
    /// followed.
    pub fn child(&self, name: &OsStr) -> io::Result<Child> {
        single_component(name)?;
        let error = match platform::open_child(&self.file, name) {
            Ok(file) => return Ok(Child::Directory(Dir { file })),
            Err(e) => e,
        };
        match platform::kind_of(&self.file, name) {
            Ok(None) => Ok(Child::Missing),
            Ok(Some(EntryKind::Directory)) | Err(_) => Err(error),
            Ok(Some(EntryKind::Symlink)) => Ok(Child::Link),
            Ok(Some(EntryKind::File | EntryKind::Other)) => Ok(Child::NotADirectory),
        }
    }

    /// Whether the directory's access list lets this process add to it, without a privilege that passes over the list.
    #[cfg(windows)]
    pub fn lets_this_process_add(&self) -> io::Result<bool> {
        platform::lets_this_process_add(&self.file)
    }

    /// Makes the directory `name` here, with `mode` before the umask, and opens it. `AlreadyExists` if the name is
    /// taken, by anything, a link included, and if something removed or replaced the new directory before it was opened:
    /// the name may be free again. Nothing found at the name is followed or changed. After any other error the new
    /// directory may be there.
    ///
    /// Only this process's account and root may be able to change this directory: another directory of the same owner,
    /// moved to the name before the open, is taken for the new one.
    #[cfg(unix)]
    pub fn create_dir(&self, name: &OsStr, mode: u32) -> io::Result<Dir> {
        single_component(name)?;
        platform::create_dir(&self.file, name, mode).map(|file| Dir { file })
    }

    /// Makes the file `name` one only `owner` can change: `owner`'s, with no access list (macOS), and its mode, given
    /// the owner's read and write, cut down to the bits of `mode`. Goes through one handle. Nothing is changed and
    /// the error is a [`Refusal`] when a link or anything else that is not a regular file is there, or the file has a
    /// second name.
    ///
    /// Only this process's account and root may be able to change this directory: a second name that somebody takes
    /// away while this looks would pass for a file's only one.
    #[cfg(unix)]
    pub fn take_file(&self, name: &OsStr, owner: (u32, u32), mode: u32) -> io::Result<()> {
        single_component(name)?;
        platform::take_file(&self.file, name, owner, mode)
    }

    /// Makes the file `name` one only the accounts `security` names can change, in the words of [`Self::set_security`].
    /// Goes through one file. Nothing is changed and the error is a [`Refusal`] when a link or anything else that is not a
    /// regular file is there, or the file has a second name.
    ///
    /// Only this process's account, SYSTEM and administrators may be able to change this directory: a second name that
    /// somebody takes away while this looks would pass for a file's only one.
    #[cfg(windows)]
    pub fn take_file(&self, name: &OsStr, security: &str) -> io::Result<()> {
        single_component(name)?;
        platform::take_file(&self.file, name, security)
    }

    /// Makes the directory `name` here with the access list of `security`, SDDL text, from the moment it is there, and
    /// opens it. `AlreadyExists` if the name is taken, by anything, a link included.
    #[cfg(windows)]
    pub fn create_dir(&self, name: &OsStr, security: &str) -> io::Result<Dir> {
        single_component(name)?;
        platform::create_dir(&self.file, name, security).map(|file| Dir { file })
    }

    /// Makes the directory one in which only root and this process's account can add, remove or swap a name: this
    /// account's, with no access list and with `mode`, which must let no one else write.
    #[cfg(unix)]
    pub fn close_to_others(&self, mode: u32) -> Result<(), NotClosed> {
        platform::close(&self.file, mode)
    }

    /// Gives the directory itself the access list of `security`, SDDL text (`O:...D:P...`), and its owner if it names
    /// one. Nothing the folder above grants is inherited any more, and what is in the directory stays as it is.
    #[cfg(windows)]
    pub fn set_security(&self, security: &str) -> io::Result<()> {
        platform::set_dir_security(&self.file, security)
    }

    /// The same directory through a second handle, whatever its path names by now.
    pub fn try_clone(&self) -> io::Result<Dir> {
        Ok(Dir {
            file: self.file.try_clone()?,
        })
    }

    /// The directory's own handle, for an operation on the directory itself (an ACL on Windows).
    pub fn file(&self) -> &File {
        &self.file
    }

    /// Opens or creates `name` in the directory; see [`OpenFile`].
    pub fn open_file(&self, name: &OsStr, how: OpenFile) -> io::Result<File> {
        single_component(name)?;
        platform::open_file(&self.file, name, how)
    }

    /// The file `name` denotes right now, or `None`. A symlink is itself, not what it points at.
    pub fn id_of(&self, name: &OsStr) -> io::Result<Option<FileId>> {
        single_component(name)?;
        Ok(platform::id_and_links_of(&self.file, name)?.map(|(id, _)| FileId(id)))
    }

    /// Whether `name` and `other` are two names of one file.
    pub fn are_one_file(&self, name: &OsStr, other: &OsStr) -> io::Result<bool> {
        single_component(name)?;
        single_component(other)?;
        let name = platform::id_and_links_of(&self.file, name)?;
        let other = platform::id_and_links_of(&self.file, other)?;
        Ok(is_one_file(name, other))
    }

    /// The `(uid, gid)` that owns the file `name` right now, or `None` if there is nothing there. Only a regular file
    /// with no other name has an owner worth keeping: a link is [`Refusal::NotRegular`] and a second name (a hard link
    /// a user planted) is [`Refusal::SecondName`]. Windows has no such pair and answers `None`.
    pub fn owner_of(&self, name: &OsStr) -> io::Result<Option<(u32, u32)>> {
        single_component(name)?;
        platform::ids_of(&self.file, name)
    }

    /// What `name` is right now, or `None` if there is nothing.
    pub fn kind_of(&self, name: &OsStr) -> io::Result<Option<EntryKind>> {
        single_component(name)?;
        platform::kind_of(&self.file, name)
    }

    /// A read-only view of this directory, for what only reads: it holds a duplicate of the handle, so it stays
    /// valid after `self` is dropped, and it has no way to write.
    pub fn reader(&self) -> io::Result<ReadDir> {
        Ok(ReadDir::from_handle(self.file.try_clone()?))
    }

    /// Gives the file `existing` a second name `new`, which must be free: `AlreadyExists` otherwise. A symlink is
    /// linked as itself, never what it points at.
    pub fn link(&self, existing: &OsStr, new: &OsStr) -> io::Result<()> {
        single_component(existing)?;
        single_component(new)?;
        platform::link(&self.file, existing, new)
    }

    /// Renames `from` to `to`, replacing `to` if it is there. Both are names in this directory.
    pub fn rename(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        single_component(from)?;
        single_component(to)?;
        platform::rename_by_name(&self.file, from, to)
    }

    /// Renames `from` to `to` in one atomic step, `AlreadyExists` if `to` is there. `Unsupported` where the platform
    /// or the filesystem cannot: the caller must not fall back to an exists-then-rename check, which is the race this
    /// call closes.
    pub fn rename_noreplace(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        single_component(from)?;
        single_component(to)?;
        platform::rename_noreplace(&self.file, from, to)
    }

    /// Renames `from` to the first of the names `to` gives for 1, 2, ... that is free, and returns that name. `None`
    /// when `from` is not there. Never replaces anything: each attempt is a [`Self::rename_noreplace`].
    pub fn rename_to_free(&self, from: &OsStr, to: impl Fn(u64) -> OsString) -> io::Result<Option<OsString>> {
        let mut attempt = 1u64;
        loop {
            let name = to(attempt);
            match self.rename_noreplace(from, &name) {
                Ok(()) => return Ok(Some(name)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => attempt += 1,
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(err),
            }
        }
    }

    /// Flushes the directory, making the renames and unlinks done in it durable. A volume with no directory flush
    /// answers an error ([`io::Error::raw_os_error`]) the caller decides on.
    pub fn sync(&self) -> io::Result<()> {
        self.file.sync_all()
    }

    /// Writes `bytes` to a new same-directory temp file, syncs it, seals it to `owner` (unix: `fchmod 0600`,
    /// `fchown(owner)`) and passes it to `protect` (the place for a Windows ACL, or a wider unix mode), but does not
    /// give it `name`: [`Staged::publish`] replaces `name` with it and [`Staged::claim`] takes `name` only if it is
    /// free. Dropped, it removes the temp file.
    pub fn stage(
        &self,
        name: &OsStr,
        bytes: &[u8],
        owner: Option<(u32, u32)>,
        protect: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<Staged<'_>> {
        single_component(name)?;
        let (temp_name, temp) = self.create_temp(name)?;
        let mut staged = Staged {
            dir: self,
            name: name.to_os_string(),
            temp_name,
            temp: Some(temp),
            pending: true,
        };
        let temp = staged.temp.as_mut().expect("just set");
        temp.write_all(bytes)?;
        temp.sync_all()?;
        platform::seal(temp, owner)?;
        protect(temp)?;
        Ok(staged)
    }

    /// Opens `name` to append to, a file this call can trust: one it created (then given to `owner`), or an
    /// existing one that is `owner`'s own with no other name (unix: owned by `owner`'s uid, or any regular file with no
    /// `owner`, and a link count of 1; Windows: a regular file with no other name, as the system makes one).
    /// Anything else at the name (another name of a file, a link, a FIFO) is unlinked and replaced by a fresh file:
    /// it is never written to, and never changed. A directory at the name is an error. An existing file's mode and
    /// owner are left as they are.
    /// For a log in a folder a user may own, where a name the user planted must not make a privileged writer
    /// change a file it did not make.
    pub fn append_own_file(&self, name: &OsStr, mode: u32, owner: Option<(u32, u32)>) -> io::Result<File> {
        self.append_own_file_with(name, mode, owner, || {})
    }

    /// [`Self::append_own_file`] with `before_append` run right before an existing name is opened: the point where a
    /// name changed by another principal meets a guard that judged it earlier.
    pub(crate) fn append_own_file_with(
        &self,
        name: &OsStr,
        mode: u32,
        owner: Option<(u32, u32)>,
        mut before_append: impl FnMut(),
    ) -> io::Result<File> {
        // Each pass after the first means the user changed the name since the last one; the loop ends once they stop.
        loop {
            match self.open_file(name, OpenFile::CreateAppend { mode }) {
                Ok(file) => {
                    give_file(&file, owner);
                    return Ok(file);
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
            before_append();
            // Opened first and judged only on failure: a name judged first can change before it is opened.
            let file = match self.open_file(name, OpenFile::Append) {
                Ok(file) => file,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => match self.kind_of(name) {
                    Ok(None) => continue,
                    Ok(Some(EntryKind::Symlink | EntryKind::Other)) => {
                        self.unlink_if_there(name)?;
                        continue;
                    }
                    Ok(Some(EntryKind::File | EntryKind::Directory)) | Err(_) => return Err(err),
                },
            };
            if platform::is_own_file(&file, owner)? {
                return Ok(file);
            }
            // Closed first: Windows does not delete a name while a handle without delete sharing is open.
            drop(file);
            self.unlink_if_there(name)?;
        }
    }

    fn unlink_if_there(&self, name: &OsStr) -> io::Result<()> {
        match self.unlink(name) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    /// Removes the name, whatever it is, but not what it points at. `NotFound` if there is none.
    pub fn unlink(&self, name: &OsStr) -> io::Result<()> {
        single_component(name)?;
        platform::unlink(&self.file, name)
    }

    /// Removes `name` and, if it is a directory, everything below it, each level through its parent's handle. No link
    /// is followed, at the name or below: a link is removed as itself. A name that is not there, at any depth, is no
    /// failure. One entry that cannot go does not stop the others; the first failure is returned.
    ///
    /// This directory must be one that only root and this process's account can change. Every directory of the tree is
    /// made one before it is listed (this account's, mode 0700, no access list), whoever could change it until then,
    /// and one that cannot be is a failure. Each is listed once, so one that another process of the same account adds
    /// to after that is not empty in the end, and is a failure too.
    ///
    /// Unix only: the one caller is the macOS plugin-folder repair and uninstall.
    #[cfg(unix)]
    pub fn remove_tree(&self, name: &OsStr) -> io::Result<()> {
        single_component(name)?;
        platform::remove_tree(&self.file, name)
    }

    /// [`Self::open`] with the right to read and rewrite the final directory's ACL through [`Self::file`], which
    /// opening for use does not ask for (and which fails where the caller lacks it).
    #[cfg(windows)]
    pub fn open_for_acl(path: &Path, create: bool) -> io::Result<Dir> {
        platform::open_dir_with(path, create, platform::ACL_RIGHTS).map(|file| Dir { file })
    }

    /// [`Self::try_clone`] with the right [`Self::open_for_acl`] asks for. Opened from this handle, so no path is
    /// resolved again.
    #[cfg(windows)]
    pub fn reopen_for_acl(&self) -> io::Result<Dir> {
        platform::reopen_for_acl(&self.file).map(|file| Dir { file })
    }

    /// Hands the directory itself to `owner` and, if given, sets its mode (unix; `0o700` for a state
    /// directory). A failed `fchown` is logged and not returned: an unprivileged run cannot give a
    /// file away and is no worse off for it. Windows has no unix ids or mode: set the ACL on
    /// [`Self::file`].
    pub fn secure(&self, owner: Option<(u32, u32)>, mode: Option<u32>) -> io::Result<()> {
        platform::secure_dir(&self.file, owner, mode)
    }

    /// Takes the directory's access list off (macOS; no other unix has one). Fails if one that is there cannot be taken
    /// off. What is in the directory keeps the entries it inherited. The directory's owner can write a new list, so
    /// [`Self::secure`] goes first.
    #[cfg(unix)]
    pub fn clear_access_list(&self) -> io::Result<()> {
        platform::access_list::clear(&self.file).map(drop)
    }

    /// Takes off the directory the flags that keep it from being changed, by root too (`chflags(1)`: immutable and
    /// append-only).
    #[cfg(target_os = "macos")]
    pub fn clear_immutable(&self) -> io::Result<()> {
        platform::flags::clear(&self.file)
    }

    /// [`Self::clear_immutable`] of what is at `name`, itself and not what it points at. A regular file with a second
    /// name is left as it is: it may be somebody's file elsewhere. So is a socket, which cannot be opened. Returns
    /// `false` for a file that still has such a flag for its second name.
    #[cfg(target_os = "macos")]
    pub fn clear_immutable_of(&self, name: &OsStr) -> io::Result<bool> {
        single_component(name)?;
        platform::flags::clear_of(&self.file, name)
    }

    /// [`Self::rename_to_free`] also of what is kept from being changed, a file with a second name included. Its flags
    /// are taken off for the rename and put back through the same handle, whatever became of the rename; that they could
    /// not be is only logged.
    #[cfg(target_os = "macos")]
    pub fn rename_immutable_to_free(&self, from: &OsStr, to: impl Fn(u64) -> OsString) -> io::Result<Option<OsString>> {
        single_component(from)?;
        platform::flags::while_clear(&self.file, from, || self.rename_to_free(from, to))
    }

    /// Writes `bytes` to `name` as a whole or not at all: a same-directory temp file is written,
    /// synced, sealed to its owner (unix: `fchmod 0600`, `fchown(owner)`), passed to `protect` (the
    /// place for a Windows ACL) and then renamed over `name`. Everything is done through the temp
    /// file's handle before the rename, and the final name is never touched after it, so a
    /// name swapped for a hard link or symlink after the rename changes nothing.
    pub fn write_atomic(
        &self,
        name: &OsStr,
        bytes: &[u8],
        owner: Option<(u32, u32)>,
        protect: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        self.write_atomic_with(name, bytes, owner, protect, || {})
    }

    /// [`Self::write_atomic`] with `after_rename` run right after the rename: the point where a
    /// name changed by another principal would meet any step that still went by the final name.
    pub(crate) fn write_atomic_with(
        &self,
        name: &OsStr,
        bytes: &[u8],
        owner: Option<(u32, u32)>,
        protect: impl FnOnce(&File) -> io::Result<()>,
        after_rename: impl FnOnce(),
    ) -> io::Result<()> {
        self.stage(name, bytes, owner, protect)?.publish_with(after_rename)
    }

    /// Removes every temp file a [`Self::stage`] of `name` left in the directory ([`is_temp_of`]), each as itself.
    /// One that cannot go does not stop the others; the first failure is returned.
    pub fn remove_temps_of(&self, name: &OsStr) -> io::Result<()> {
        single_component(name)?;
        let mut first_failure = None;
        for found in self.reader()?.names()? {
            if !is_temp_of(&found, name) {
                continue;
            }
            match platform::unlink(&self.file, &found) {
                Err(err) if err.kind() != io::ErrorKind::NotFound => {
                    first_failure.get_or_insert(err);
                }
                _ => {}
            }
        }
        first_failure.map_or(Ok(()), Err)
    }

    /// A new file named after `name` that nobody else holds, and its name.
    fn create_temp(&self, name: &OsStr) -> io::Result<(OsString, File)> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let temp_name = temp_name_of(name, std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
            match platform::create_temp(&self.file, &temp_name) {
                Ok(file) => return Ok((temp_name, file)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
    }
}

/// The name of the temp file a [`Dir::stage`] of `name` writes: `.<name>.<pid>.<n>.tmp`.
fn temp_name_of(name: &OsStr, pid: u32, n: u64) -> OsString {
    let mut temp_name = OsString::from(".");
    temp_name.push(name);
    temp_name.push(format!(".{pid}.{n}.tmp"));
    temp_name
}

/// Whether `candidate` is a name [`Dir::stage`] gives the temp file of `name`, one a write cut short leaves behind.
pub fn is_temp_of(candidate: &OsStr, name: &OsStr) -> bool {
    written_through(candidate) == Some(name.as_encoded_bytes())
}

/// The name, as encoded bytes, whose temp file [`Dir::stage`] would call `candidate`. `None` if it is no such name.
pub fn written_through(candidate: &OsStr) -> Option<&[u8]> {
    fn before_number(name: &[u8]) -> Option<&[u8]> {
        let dot = name.iter().rposition(|&b| b == b'.')?;
        let number = &name[dot + 1..];
        (!number.is_empty() && number.iter().all(u8::is_ascii_digit)).then(|| &name[..dot])
    }
    let numbered = candidate.as_encoded_bytes().strip_prefix(b".")?.strip_suffix(b".tmp")?;
    before_number(numbered).and_then(before_number)
}

/// A complete temp file in a [`Dir`] that does not yet have its final name; see [`Dir::stage`].
pub struct Staged<'a> {
    dir: &'a Dir,
    name: OsString,
    temp_name: OsString,
    temp: Option<File>,
    /// The temp name still exists and is ours to remove.
    pending: bool,
}

impl Staged<'_> {
    /// Renames the temp file over the final name, replacing what is there.
    pub fn publish(self) -> io::Result<()> {
        self.publish_with(|| {})
    }

    /// [`Self::publish`] with `after_rename` run right after the rename.
    pub(crate) fn publish_with(mut self, after_rename: impl FnOnce()) -> io::Result<()> {
        let temp = self.temp.as_ref().expect("held until dropped");
        platform::rename(&self.dir.file, temp, &self.temp_name, &self.name)?;
        // The temp name is gone: it is the final name now.
        self.pending = false;
        after_rename();
        Ok(())
    }

    /// Gives the temp file the final name if that is free (`AlreadyExists` otherwise), by one rename that refuses to
    /// replace: two claims of one name cannot both win, a reader never sees a partial file, and the file never has
    /// a second name. Where the platform or filesystem has no such rename the error is `Unsupported`; nothing is
    /// claimed, and the temp name is removed on drop.
    pub fn claim(self) -> io::Result<()> {
        self.claim_with(|| {})
    }

    /// [`Self::claim`] with `after_claim` run right after the name is taken, before the staged value is dropped.
    pub(crate) fn claim_with(mut self, after_claim: impl FnOnce()) -> io::Result<()> {
        // Closed first: Windows renames a name only once no handle without delete sharing is open on it.
        drop(self.temp.take());
        self.dir.rename_noreplace(&self.temp_name, &self.name)?;
        self.pending = false;
        after_claim();
        Ok(())
    }
}

impl Drop for Staged<'_> {
    fn drop(&mut self) {
        // Closed first: Windows does not let a name be deleted while a handle that does not share delete is open.
        drop(self.temp.take());
        if self.pending {
            // The caller already has its answer, so a failure is logged, not returned: the name stays in a folder
            // a user may own. Gone already is fine.
            match platform::unlink(&self.dir.file, &self.temp_name) {
                Err(err) if err.kind() != io::ErrorKind::NotFound => {
                    tracing::warn!(error = &err as &dyn std::error::Error, temp = %self.temp_name.to_string_lossy(), "a temporary file was left behind");
                }
                _ => {}
            }
        }
    }
}

/// Hands the open file to `owner` (unix `fchown`; Windows has no unix ids). A failure is logged and not returned: an
/// unprivileged run cannot give a file away and is no worse off for it.
pub fn give_file(file: &File, owner: Option<(u32, u32)>) {
    platform::give_file(file, owner);
}

/// Makes `dir` (and the folders above it) if missing and frees `name` in it, for a privileged step about to create
/// `name` itself by path, as a socket bind does, in a folder the interactive user may own. Both go through a handle
/// opened without following a symlink: a link planted on the way is refused ([`Refusal`]), and what is at `name`
/// (a stale file, or a link) is unlinked as itself. A name that is not there is `Ok`; one that cannot be unlinked is
/// an error.
pub fn make_dir_and_free_name(dir: &Path, name: &OsStr) -> io::Result<()> {
    match Dir::open(dir, true, None)?.unlink(name) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// The whole file `name` in the directory `dir`, through a handle that shares delete, so a replace of the file does
/// not wait for the read. A symlink at the name is an error, not followed.
fn read_whole(dir: &File, name: &OsStr) -> io::Result<Vec<u8>> {
    single_component(name)?;
    platform::read_to_end(platform::open_file(dir, name, OpenFile::Read)?)
}

/// [`read_whole`] for a file this process may read by [`trail::may_read`]: any other is refused before a byte is read.
fn read_whole_vouched(dir: &File, name: &OsStr) -> io::Result<Vec<u8>> {
    single_component(name)?;
    let file = platform::open_file(dir, name, OpenFile::Read)?;
    platform::vouch_for(dir, &file, &platform::caller()?)?;
    platform::read_to_end(file)
}

/// Whether two names are names of one file, given the id and the number of names of what each denotes. Equal ids alone
/// do not say so: they are 64 bits, which on ReFS do not tell every two files apart.
fn is_one_file(name: Option<(platform::FileId, u64)>, other: Option<(platform::FileId, u64)>) -> bool {
    match (name, other) {
        (Some((name, _)), Some((other, links))) => name == other && links >= 2,
        _ => false,
    }
}

/// `name` must be one ordinary file name: no separator, and not empty, `.` or `..`.
fn single_component(name: &OsStr) -> io::Result<()> {
    let mut components = Path::new(name).components();
    match (components.next(), components.next()) {
        (Some(std::path::Component::Normal(only)), None) if only == name => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a single file name",
        )),
    }
}

#[cfg(test)]
#[path = "dir_tests.rs"]
mod dir_tests;
