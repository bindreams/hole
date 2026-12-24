//! Unix half of [`super::Dir`]: `openat`, `mkdirat`, `fstatat`, `unlinkat`, `renameat`, `fchown`, `fchmod`.

use std::collections::VecDeque;
use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path};

use super::trail::{Owner, Trail};
use super::{EntryKind, OpenFile, Refusal};

#[cfg(target_os = "macos")]
mod access_list;
/// Only macOS has the access lists [`clear`](access_list::clear) takes off.
#[cfg(not(target_os = "macos"))]
mod access_list {
    pub(super) fn clear(_file: &std::fs::File) -> std::io::Result<()> {
        Ok(())
    }
}

/// Who is opening: this process's effective uid.
pub type Caller = u32;

/// The running process as a [`Caller`].
pub(super) fn caller() -> io::Result<Caller> {
    // SAFETY: geteuid takes no arguments and cannot fail.
    Ok(unsafe { libc::geteuid() })
}

/// Root is the system; every other uid is a user.
fn owner_of_uid(uid: u32) -> Owner<u32> {
    match uid {
        0 => Owner::Privileged,
        uid => Owner::User(uid),
    }
}

/// [`super::open_regular`].
pub(super) fn open_regular(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Refusal::NotRegular.into_io_error());
    }
    Ok(file)
}

/// `(device, inode)`.
pub(super) type FileId = (u64, u64);

/// What `fstat` or `fstatat` says; the only input to the trust and kind decisions.
#[derive(Clone, Copy, Debug)]
pub(super) struct Meta {
    pub dev: u64,
    pub ino: u64,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    /// The file's link count: how many names it has.
    pub links: u64,
}

impl Meta {
    fn owner(&self) -> Owner<u32> {
        owner_of_uid(self.uid)
    }

    #[allow(clippy::useless_conversion)] // `mode_t` is `u16` on macOS, `u32` on Linux
    fn kind(&self) -> EntryKind {
        match self.mode & u32::from(libc::S_IFMT) {
            m if m == u32::from(libc::S_IFLNK) => EntryKind::Symlink,
            m if m == u32::from(libc::S_IFDIR) => EntryKind::Directory,
            m if m == u32::from(libc::S_IFREG) => EntryKind::File,
            _ => EntryKind::Other,
        }
    }
}

// libc wrappers -------------------------------------------------------------------------------------------------------

fn cstr(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))
}

fn check(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

fn open_fd(dir: RawFd, name: &CString, flags: libc::c_int, mode: u32) -> io::Result<OwnedFd> {
    // SAFETY: `name` is a valid NUL-terminated string and `dir` an open directory, both for the call.
    let fd = check(unsafe { libc::openat(dir, name.as_ptr(), flags | libc::O_CLOEXEC, mode) })?;
    // SAFETY: `openat` returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Opens a directory for lookup only, which asks the caller for search permission and not for read: a
/// directory a caller can pass through but not list (`0o311`) is on a usable path. A handle opened
/// this way names children (`openat`, `fstatat`, `mkdirat`, `readlinkat`, `fstat`) and is not for
/// `fchown`, `fchmod` or `fsync`. Other unix: an ordinary read open, which asks for read as well.
#[cfg(target_os = "linux")]
const SEARCH_ONLY: libc::c_int = libc::O_PATH;
#[cfg(target_os = "macos")]
const SEARCH_ONLY: libc::c_int = libc::O_SEARCH;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const SEARCH_ONLY: libc::c_int = libc::O_RDONLY;

/// The directory `name` in `dir`, for lookup only; see [`SEARCH_ONLY`].
fn open_dir_at(dir: RawFd, name: &CString) -> io::Result<OwnedFd> {
    open_fd(dir, name, SEARCH_ONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW, 0)
}

/// `dir` again, for use: readable, so that `fchown`, `fchmod` and `fsync` work on it. Through the
/// handle in hand (`.`), so no path is resolved again.
fn reopen_for_use(dir: RawFd) -> io::Result<OwnedFd> {
    open_fd(
        dir,
        &CString::new(".").expect("no NUL"),
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        0,
    )
}

#[allow(clippy::unnecessary_cast, clippy::useless_conversion)] // the stat fields differ in width per platform
fn meta_of(st: &libc::stat) -> Meta {
    Meta {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        uid: st.st_uid,
        gid: st.st_gid,
        mode: u32::from(st.st_mode),
        links: st.st_nlink as u64,
    }
}

fn fstat(fd: RawFd) -> io::Result<Meta> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `fd` is open and `st` is a valid out-pointer.
    check(unsafe { libc::fstat(fd, st.as_mut_ptr()) })?;
    // SAFETY: `fstat` succeeded and filled `st`.
    Ok(meta_of(&unsafe { st.assume_init() }))
}

/// What `name` in `dir` is, not following a symlink.
fn fstatat_nofollow(dir: RawFd, name: &CString) -> io::Result<Meta> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `name` is a valid NUL-terminated string, `dir` is open and `st` is a valid out-pointer.
    check(unsafe { libc::fstatat(dir, name.as_ptr(), st.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW) })?;
    // SAFETY: `fstatat` succeeded and filled `st`.
    Ok(meta_of(&unsafe { st.assume_init() }))
}

fn readlink_at(dir: RawFd, name: &CString) -> io::Result<OsString> {
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: `buf` is valid for `buf.len()` bytes; the rest as above.
    let n = unsafe { libc::readlinkat(dir, name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(n as usize);
    Ok(OsString::from_vec(buf))
}

fn open_start(path: &str) -> io::Result<OwnedFd> {
    open_fd(
        libc::AT_FDCWD,
        &CString::new(path).expect("no NUL"),
        SEARCH_ONLY | libc::O_DIRECTORY,
        0,
    )
}

// Path resolution -----------------------------------------------------------------------------------------------------

enum Step {
    Root,
    Parent,
    Name(OsString),
}

/// How many links one walk follows: the kernel's own bound on a path, `MAXSYMLINKS` (Linux
/// `include/linux/namei.h`: 40; macOS and the BSDs `sys/param.h`: 32).
#[cfg(target_os = "linux")]
const MAX_LINKS: usize = 40;
#[cfg(not(target_os = "linux"))]
const MAX_LINKS: usize = 32;

fn steps_of(path: &Path) -> VecDeque<Step> {
    path.components()
        .filter_map(|component| match component {
            Component::RootDir => Some(Step::Root),
            Component::ParentDir => Some(Step::Parent),
            Component::Normal(name) => Some(Step::Name(name.to_os_string())),
            Component::CurDir | Component::Prefix(_) => None,
        })
        .collect()
}

/// The folder the walk stands in.
struct Standing {
    fd: OwnedFd,
}

impl Standing {
    /// The folder's owner as the rule judges it.
    fn owner(&self) -> io::Result<Owner<u32>> {
        Ok(fstat(self.fd.as_raw_fd())?.owner())
    }
}

/// What the walk has left to do and what it has followed: the inputs to [`Trail`]'s decisions.
struct Walk {
    steps: VecDeque<Step>,
    trail: Trail<u32>,
}

/// Opens the folder `name` in `dir`, which the process of uid `maker` just made. A user who can write in `dir` can swap
/// the name between the `mkdirat` and here, and a swapped-in directory is theirs, a hard link is not a directory, and a
/// link is never followed. Only a directory `maker` owns is taken for the one it made.
fn open_made_folder(dir: RawFd, name: &CString, maker: u32) -> io::Result<OwnedFd> {
    let made = match open_fd(
        dir,
        name,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        0,
    ) {
        Ok(fd) => fd,
        Err(err) => {
            return Err(match fstatat_nofollow(dir, name).map(|entry| entry.kind()) {
                Ok(EntryKind::Symlink) => Refusal::Symlink.into_io_error(),
                Ok(EntryKind::File | EntryKind::Other) => Refusal::NotDirectory.into_io_error(),
                Ok(EntryKind::Directory) | Err(_) => err,
            });
        }
    };
    let found = fstat(made.as_raw_fd())?.uid;
    if found != maker {
        return Err(Refusal::ForeignOwner { uid: found }.into_io_error());
    }
    Ok(made)
}

/// Hands the folder `name` in `dir`, which the walk just made as the process of uid `maker`, to `uid` (the group is
/// left as it is). The handle that [`open_made_folder`] judged is the one handed over.
fn give_made_folder(dir: RawFd, name: &CString, maker: u32, uid: u32) -> io::Result<()> {
    if uid == maker {
        return Ok(());
    }
    let made = open_made_folder(dir, name, maker)?;
    // SAFETY: the descriptor is open for the call; a group of `-1` leaves the group alone.
    check(unsafe { libc::fchown(made.as_raw_fd(), uid, libc::gid_t::MAX) }).map(|_| ())
}

/// Opens the directory `name` in `cur`, or makes progress towards it: `Ok(Some(next))` is the directory;
/// `Ok(None)` is a followed symlink whose target was put in front of the walk's steps.
fn descend(cur: &Standing, name: &OsStr, create: bool, walk: &mut Walk) -> io::Result<Option<Standing>> {
    let cname = cstr(name)?;
    loop {
        let open_err = match open_dir_at(cur.fd.as_raw_fd(), &cname) {
            Ok(fd) => return Ok(Some(Standing { fd })),
            Err(err) => err,
        };
        // The errno of a failed no-follow open differs per platform and per kind of entry, so
        // what the entry is decides, not the errno.
        let entry = match fstatat_nofollow(cur.fd.as_raw_fd(), &cname) {
            Ok(entry) => entry,
            Err(err) if err.kind() == io::ErrorKind::NotFound && create => {
                walk.trail.create_in(|| cur.owner())?;
                // SAFETY: `cname` is a valid NUL-terminated string and `cur` an open directory.
                match check(unsafe { libc::mkdirat(cur.fd.as_raw_fd(), cname.as_ptr(), 0o777) }) {
                    Ok(_) => {
                        // The folder is the maker's on disk. Below a user's link it must be the user's, or the next
                        // walk through the link refuses what this one made.
                        if let Some(&uid) = walk.trail.led_by() {
                            give_made_folder(cur.fd.as_raw_fd(), &cname, caller()?, uid)?;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(err) => return Err(err),
                }
                continue;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Err(err),
            Err(_) => return Err(open_err),
        };
        return match entry.kind() {
            EntryKind::Symlink => {
                let parent = fstat(cur.fd.as_raw_fd())?;
                walk.trail
                    .follow(&parent.owner(), &entry.owner())
                    .map_err(Refusal::into_io_error)?;
                let target = readlink_at(cur.fd.as_raw_fd(), &cname)?;
                let mut expansion = steps_of(Path::new(&target));
                expansion.append(&mut walk.steps);
                walk.steps = expansion;
                Ok(None)
            }
            EntryKind::Directory => Err(open_err),
            EntryKind::File | EntryKind::Other => Err(Refusal::NotDirectory.into_io_error()),
        };
    }
}

pub(super) fn open_dir(path: &Path, create: bool, owner: Option<(u32, u32)>, caller: Caller) -> io::Result<File> {
    let mut walk = Walk {
        steps: steps_of(path),
        trail: Trail::new(MAX_LINKS),
    };
    let rooted = matches!(walk.steps.front(), Some(Step::Root));
    let mut cur = Standing {
        fd: open_start(if rooted { "/" } else { "." })?,
    };
    if rooted {
        walk.steps.pop_front();
    }
    while let Some(step) = walk.steps.pop_front() {
        match step {
            Step::Root => cur = Standing { fd: open_start("/")? },
            Step::Parent => {
                cur = Standing {
                    fd: open_dir_at(cur.fd.as_raw_fd(), &CString::new("..").expect("no NUL"))?,
                };
            }
            Step::Name(name) => {
                if let Some(next) = descend(&cur, &name, create, &mut walk)? {
                    cur = next;
                }
            }
        }
    }

    walk.trail.end_at(|| cur.owner())?;
    if let Some((uid, _)) = owner {
        let found = fstat(cur.fd.as_raw_fd())?.uid;
        if found != uid && found != caller {
            return Err(Refusal::ForeignOwner { uid: found }.into_io_error());
        }
    }
    Ok(File::from(reopen_for_use(cur.fd.as_raw_fd())?))
}

// Operations relative to a directory ----------------------------------------------------------------------------------

/// `mkdirat`, then [`open_new_folder`].
#[allow(clippy::unnecessary_cast)] // `mode_t` is `u16` on macOS, `u32` on Linux
pub(super) fn create_dir(dir: &File, name: &OsStr, mode: u32) -> io::Result<File> {
    let cname = cstr(name)?;
    let maker = caller()?;
    // SAFETY: `cname` is a valid NUL-terminated string and `dir` an open directory.
    check(unsafe { libc::mkdirat(dir.as_raw_fd(), cname.as_ptr(), mode as libc::mode_t) })?;
    open_new_folder(dir.as_raw_fd(), &cname, maker).map(File::from)
}

/// [`open_made_folder`] for a caller that wants a new folder or none: [`taken_if_replaced`] on its error.
fn open_new_folder(dir: RawFd, name: &CString, maker: u32) -> io::Result<OwnedFd> {
    open_made_folder(dir, name, maker).map_err(taken_if_replaced)
}

/// `AlreadyExists` for an error that says the name no longer holds the folder just made there. Any other says nothing
/// about the name and stays: the folder may be the one made.
fn taken_if_replaced(err: io::Error) -> io::Error {
    let replaced = Refusal::from_error(&err).is_some()
        || matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP));
    if replaced {
        io::Error::new(io::ErrorKind::AlreadyExists, err)
    } else {
        err
    }
}

/// What [`open_file`] asks of the system for one [`OpenFile`].
struct Opening {
    flags: libc::c_int,
    mode: u32,
}

pub(super) fn open_file(dir: &File, name: &OsStr, how: OpenFile) -> io::Result<File> {
    // `O_NONBLOCK` keeps the open of a FIFO planted at the name from waiting for a peer that never comes; it does
    // nothing to a regular file.
    let opening = match how {
        OpenFile::CreateNew { mode } => Opening {
            flags: libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
            mode,
        },
        OpenFile::Existing => Opening {
            flags: libc::O_RDWR,
            mode: 0,
        },
        OpenFile::Read => Opening {
            flags: libc::O_RDONLY | libc::O_NONBLOCK,
            mode: 0,
        },
        OpenFile::Append => Opening {
            flags: libc::O_WRONLY | libc::O_APPEND | libc::O_NONBLOCK,
            mode: 0,
        },
        OpenFile::CreateAppend { mode } => Opening {
            flags: libc::O_WRONLY | libc::O_APPEND | libc::O_CREAT | libc::O_EXCL,
            mode,
        },
    };
    let fd = match open_fd(
        dir.as_raw_fd(),
        &cstr(name)?,
        opening.flags | libc::O_NOFOLLOW,
        opening.mode,
    ) {
        Ok(fd) => fd,
        // `O_NOFOLLOW` fails on a symlink at the name: it is the refusal the variant gives a symlink, if it has one.
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(match how.refusal_of(|| Ok(EntryKind::Symlink))? {
                Some(refusal) => refusal.into_io_error(),
                None => err,
            });
        }
        Err(err) => return Err(err),
    };
    let file = File::from(fd);
    if !how.looks_after_a_nofollow_open() {
        return Ok(file);
    }
    match how.refusal_of(|| Ok(fstat(file.as_raw_fd())?.kind()))? {
        Some(refusal) => Err(refusal.into_io_error()),
        None => Ok(file),
    }
}

/// Refuses `file`, a file `reader` reads from `dir`, where [`super::trail::may_read`] does.
pub(super) fn vouch_for(dir: &File, file: &File, reader: &Caller) -> io::Result<()> {
    let meta = file.metadata()?;
    super::trail::may_read(&owner_of_uid(meta.uid()), meta.nlink(), &owner_of_uid(*reader), || {
        Ok(owner_of_uid(fstat(dir.as_raw_fd())?.uid))
    })
}

/// What `fstat` says about a file: the only input to [`trusted_appender`] and [`ids_of`]'s refusals.
#[derive(Clone, Copy, Debug)]
pub(super) struct Facts {
    pub regular: bool,
    pub uid: u32,
    /// The file's link count: how many names it has.
    pub links: u64,
}

impl Facts {
    /// A regular file with no other name. A second name is what a hard link a user planted adds, and a write
    /// through one name changes the file at the other.
    pub(super) fn is_a_regular_file_with_one_name(self) -> bool {
        self.regular && self.links == 1
    }
}

/// Whether a file found at a log's name is one a privileged writer may append to: a regular file with no other name
/// that `owner` owns. With no `owner`, no ownership is expected and any such file will do.
pub(super) fn trusted_appender(facts: Facts, owner: Option<(u32, u32)>) -> bool {
    facts.is_a_regular_file_with_one_name() && owner.is_none_or(|(uid, _)| facts.uid == uid)
}

pub(super) fn is_own_file(file: &File, owner: Option<(u32, u32)>) -> io::Result<bool> {
    let meta = file.metadata()?;
    Ok(trusted_appender(
        Facts {
            regular: meta.is_file(),
            uid: meta.uid(),
            links: meta.nlink(),
        },
        owner,
    ))
}

/// A new file for [`super::Dir::write_atomic`].
pub(super) fn create_temp(dir: &File, name: &OsStr) -> io::Result<File> {
    open_file(dir, name, OpenFile::CreateNew { mode: 0o600 })
}

/// The file at `name` and how many names it has, or `None` if there is nothing.
pub(super) fn id_and_links_of(dir: &File, name: &OsStr) -> io::Result<Option<(FileId, u64)>> {
    match fstatat_nofollow(dir.as_raw_fd(), &cstr(name)?) {
        Ok(meta) => Ok(Some(((meta.dev, meta.ino), meta.links))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

pub(super) fn ids_of(dir: &File, name: &OsStr) -> io::Result<Option<(u32, u32)>> {
    match fstatat_nofollow(dir.as_raw_fd(), &cstr(name)?) {
        Ok(meta) => {
            let facts = Facts {
                regular: meta.kind() == EntryKind::File,
                uid: meta.uid,
                links: meta.links,
            };
            match (facts.is_a_regular_file_with_one_name(), facts.regular) {
                (true, _) => Ok(Some((meta.uid, meta.gid))),
                (false, false) => Err(Refusal::NotRegular.into_io_error()),
                (false, true) => Err(Refusal::SecondName.into_io_error()),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

pub(super) fn kind_of(dir: &File, name: &OsStr) -> io::Result<Option<EntryKind>> {
    match fstatat_nofollow(dir.as_raw_fd(), &cstr(name)?) {
        Ok(meta) => Ok(Some(meta.kind())),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// The names in `dir`. `read_from` reads through a new open of `.` made from the handle, so the listing has its own
/// offset and starts at the top; only a directory that was removed falls back to a duplicate, and lists nothing.
pub(super) fn names(dir: &File) -> io::Result<Vec<OsString>> {
    let listing = rustix::fs::Dir::read_from(dir)?;
    let mut names = Vec::new();
    for entry in listing {
        let name = entry?.file_name().to_bytes().to_vec();
        if name != b"." && name != b".." {
            names.push(OsString::from_vec(name));
        }
    }
    Ok(names)
}

pub(super) fn file_id(file: &File) -> io::Result<FileId> {
    let meta = file.metadata()?;
    Ok((meta.dev(), meta.ino()))
}

pub(super) fn unlink(dir: &File, name: &OsStr) -> io::Result<()> {
    // SAFETY: the name is a valid NUL-terminated string and `dir` an open directory.
    check(unsafe { libc::unlinkat(dir.as_raw_fd(), cstr(name)?.as_ptr(), 0) }).map(|_| ())
}

/// One directory being emptied: its open handle, the names not yet visited and the first failure in it.
struct Level {
    dir: File,
    name: OsString,
    pending: Vec<OsString>,
    failure: Option<io::Error>,
}

/// What a name in an open directory turned out to be.
enum Entered {
    /// A file or a link, now unlinked.
    Unlinked,
    Directory(File),
}

/// Unlinks `name` in `parent` if it is not a directory; otherwise opens it, with no link followed.
fn enter(parent: &File, name: &OsStr) -> io::Result<Entered> {
    let cname = cstr(name)?;
    if fstatat_nofollow(parent.as_raw_fd(), &cname)?.kind() != EntryKind::Directory {
        unlink(parent, name)?;
        return Ok(Entered::Unlinked);
    }
    open_directory(parent, &cname).map(Entered::Directory)
}

fn open_directory(parent: &File, name: &CString) -> io::Result<File> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
    open_fd(parent.as_raw_fd(), name, flags, 0).map(File::from)
}

fn remove_dir(parent: &File, name: &OsStr) -> io::Result<()> {
    // SAFETY: the name is a valid NUL-terminated string and `parent` an open directory.
    check(unsafe { libc::unlinkat(parent.as_raw_fd(), cstr(name)?.as_ptr(), libc::AT_REMOVEDIR) }).map(|_| ())
}

/// Whether a removal of the directory `name` in `parent` that `failed` is to be tried again: something was added to it
/// or put in its place since it was emptied, or it is gone. Otherwise another pass has nothing to remove and the failure
/// stands, also when what is there cannot be looked at.
fn may_go_next_time(parent: &File, name: &OsStr, failed: &io::Error) -> bool {
    if !matches!(
        failed.kind(),
        io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::NotADirectory
    ) {
        return false;
    }
    let now = cstr(name).and_then(|name| names(&open_directory(parent, &name)?));
    match now {
        Ok(names) => !names.is_empty(),
        // macOS answers `ELOOP` for a link, Linux `ENOTDIR`.
        Err(e) => {
            matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory)
                || e.raw_os_error() == Some(libc::ELOOP)
        }
    }
}

/// `name` in `dir` and, if it is a directory, everything below it: [`empty`], then the directory itself.
pub(super) fn remove_tree(dir: &File, name: &OsStr) -> io::Result<()> {
    remove_tree_with(dir, name, enter)
}

/// [`remove_tree`] with the look at each name handed in, so that a test can let another process act right before it.
fn remove_tree_with(
    dir: &File,
    name: &OsStr,
    mut enter: impl FnMut(&File, &OsStr) -> io::Result<Entered>,
) -> io::Result<()> {
    loop {
        let tree = match enter(dir, name)? {
            Entered::Unlinked => return Ok(()),
            Entered::Directory(tree) => tree,
        };
        empty_with(&tree, &mut enter)?;
        match remove_dir(dir, name) {
            Err(e) if may_go_next_time(dir, name, &e) => {}
            result => return result,
        }
    }
}

/// Removes everything in `dir`. Each level is opened through its parent's handle with no link followed, and one failing
/// entry does not stop the others: the first failure is returned once the rest were tried. The levels wait on the heap,
/// one descriptor each, so a tree deeper than the process has descriptors fails at an open, and the stack never grows
/// with the depth.
///
/// Another process may be working in the tree. A name it removed first is gone, as asked. What it adds is removed too: a
/// level is done when a new listing of it is empty.
pub(super) fn empty(dir: &File) -> io::Result<()> {
    empty_with(dir, enter)
}

fn empty_with(dir: &File, mut enter: impl FnMut(&File, &OsStr) -> io::Result<Entered>) -> io::Result<()> {
    let level = |dir: File, name: OsString| Level {
        dir,
        name,
        pending: Vec::new(),
        failure: None,
    };
    let mut levels = vec![level(dir.try_clone()?, OsString::new())];
    while let Some(top) = levels.last_mut() {
        if let Some(entry) = top.pending.pop() {
            match enter(&top.dir, &entry) {
                Ok(Entered::Unlinked) => {}
                Ok(Entered::Directory(dir)) => levels.push(level(dir, entry)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    top.failure.get_or_insert(e);
                }
            }
            continue;
        }
        if top.failure.is_none() {
            match names(&top.dir) {
                Ok(left) => top.pending = left,
                Err(e) => top.failure = Some(e),
            }
            if !top.pending.is_empty() {
                continue;
            }
        }
        let Some(done) = levels.pop() else {
            return Ok(());
        };
        let Some(parent) = levels.last_mut() else {
            return done.failure.map_or(Ok(()), Err);
        };
        let removed = match done.failure {
            Some(e) => Err(e),
            None => remove_dir(&parent.dir, &done.name),
        };
        match removed {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            // The parent's next listing names it again.
            Err(e) if may_go_next_time(&parent.dir, &done.name, &e) => {}
            Err(e) => {
                parent.failure.get_or_insert(e);
            }
        }
    }
    Ok(())
}

/// `from` to `to`, both in `dir`, replacing `to`. `_temp` is the open file at `from`: Windows renames by its handle.
pub(super) fn rename(dir: &File, _temp: &File, from: &OsStr, to: &OsStr) -> io::Result<()> {
    rename_by_name(dir, from, to)
}

/// `from` to `to`, both in `dir`, replacing `to`.
pub(super) fn rename_by_name(dir: &File, from: &OsStr, to: &OsStr) -> io::Result<()> {
    let (from, to) = (cstr(from)?, cstr(to)?);
    // SAFETY: both names are valid NUL-terminated strings and `dir` an open directory.
    check(unsafe { libc::renameat(dir.as_raw_fd(), from.as_ptr(), dir.as_raw_fd(), to.as_ptr()) }).map(|_| ())
}

/// `from` to `to`, both in `dir`, in one step that fails with `AlreadyExists` instead of replacing `to`.
/// `Unsupported` when the kernel or the filesystem has no such rename.
#[cfg(target_os = "linux")]
pub(super) fn rename_noreplace(dir: &File, from: &OsStr, to: &OsStr) -> io::Result<()> {
    let (from, to) = (cstr(from)?, cstr(to)?);
    // SAFETY: both names are valid NUL-terminated strings and `dir` an open directory, all for the call.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            dir.as_raw_fd(),
            from.as_ptr(),
            dir.as_raw_fd(),
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(errno) if renameat2_unavailable(errno) => Err(io::ErrorKind::Unsupported.into()),
        _ => Err(err),
    }
}

/// The kernel or the filesystem does not offer `renameat2` with the flag. `EPERM` is not among these: it is a
/// refusal of this rename (a sticky directory, a security module), not a filesystem without the flag, and the
/// "filesystem has no no-replace rename" error built from `Unsupported` would misname it.
#[cfg(target_os = "linux")]
pub(super) fn renameat2_unavailable(errno: i32) -> bool {
    matches!(errno, libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
}

#[cfg(target_os = "macos")]
pub(super) fn rename_noreplace(dir: &File, from: &OsStr, to: &OsStr) -> io::Result<()> {
    let (from, to) = (cstr(from)?, cstr(to)?);
    // SAFETY: both names are valid NUL-terminated strings and `dir` an open directory, all for the call.
    let rc = unsafe {
        libc::renameatx_np(
            dir.as_raw_fd(),
            from.as_ptr(),
            dir.as_raw_fd(),
            to.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        // The volume does not support `RENAME_EXCL`.
        Some(libc::ENOTSUP | libc::EINVAL) => Err(io::ErrorKind::Unsupported.into()),
        _ => Err(err),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn rename_noreplace(_dir: &File, _from: &OsStr, _to: &OsStr) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// A second name `new` for `existing`, both in `dir`. `linkat` without `AT_SYMLINK_FOLLOW` links a symlink as
/// itself.
pub(super) fn link(dir: &File, existing: &OsStr, new: &OsStr) -> io::Result<()> {
    let (existing, new) = (cstr(existing)?, cstr(new)?);
    // SAFETY: both names are valid NUL-terminated strings and `dir` an open directory.
    check(unsafe { libc::linkat(dir.as_raw_fd(), existing.as_ptr(), dir.as_raw_fd(), new.as_ptr(), 0) }).map(|_| ())
}

/// `fchown`; a failure is logged and swallowed (see [`super::Dir::secure`]).
fn chown_best_effort(file: &File, owner: Option<(u32, u32)>) {
    let Some((uid, gid)) = owner else { return };
    // SAFETY: the descriptor is open for the call.
    if let Err(err) = check(unsafe { libc::fchown(file.as_raw_fd(), uid, gid) }) {
        tracing::warn!(error = &err as &dyn std::error::Error, "chown failed");
    }
}

pub(super) fn give_file(file: &File, owner: Option<(u32, u32)>) {
    chown_best_effort(file, owner);
}

/// The rest of `file`.
pub(super) fn read_to_end(mut file: File) -> io::Result<Vec<u8>> {
    use std::io::Read;

    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub(super) fn secure_dir(dir: &File, owner: Option<(u32, u32)>, mode: Option<u32>) -> io::Result<()> {
    if owner.is_none() && mode.is_none() {
        return Ok(());
    }
    // The owner first: a folder's owner can write a new list.
    chown_best_effort(dir, owner);
    access_list::clear(dir)?;
    match mode {
        Some(mode) => dir.set_permissions(std::fs::Permissions::from_mode(mode)),
        None => Ok(()),
    }
}

pub(super) fn seal(file: &File, owner: Option<(u32, u32)>) -> io::Result<()> {
    // A file already owned as asked is left alone: `fchown` to the owner it has is not needed.
    let already = match owner {
        Some((uid, gid)) => fstat(file.as_raw_fd()).is_ok_and(|meta| (meta.uid, meta.gid) == (uid, gid)),
        None => false,
    };
    if !already {
        chown_best_effort(file, owner);
    }
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
}

#[cfg(test)]
#[path = "unix_tests.rs"]
mod unix_tests;
