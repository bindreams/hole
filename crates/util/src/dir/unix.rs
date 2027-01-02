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
use super::{EntryKind, NotClosed, OpenFile, Refusal, Route};

#[cfg(target_os = "macos")]
pub mod access_list;
#[cfg(target_os = "macos")]
pub(super) mod flags;
/// Only macOS has the access lists that `chmod +a` writes.
#[cfg(not(target_os = "macos"))]
pub mod access_list {
    use std::fs::File;
    use std::io;

    pub fn lets_others_change(_file: &File, _trusted: &[libc::uid_t]) -> io::Result<bool> {
        Ok(false)
    }

    pub fn lets_others_in(_file: &File, _trusted: &[libc::uid_t]) -> io::Result<bool> {
        Ok(false)
    }

    pub(in crate::dir) fn clear(_file: &File) -> io::Result<bool> {
        Ok(false)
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

/// A `gid` for `fchown` that leaves the group as it is.
const SAME_GROUP: u32 = libc::gid_t::MAX;

/// Hands the folder `name` in `dir`, which the walk just made as the process of uid `maker`, to `uid` and `gid`. The
/// handle that [`open_made_folder`] judged is the one handed over.
fn give_made_folder(dir: RawFd, name: &CString, maker: u32, (uid, gid): (u32, u32)) -> io::Result<()> {
    if uid == maker {
        return Ok(());
    }
    let made = open_made_folder(dir, name, maker)?;
    // SAFETY: the descriptor is open for the call.
    check(unsafe { libc::fchown(made.as_raw_fd(), uid, gid) }).map(|_| ())
}

/// Opens the directory `name` in `cur`, or makes progress towards it: `Ok(Some(next))` is the directory;
/// `Ok(None)` is a followed symlink whose target was put in front of the walk's steps.
fn descend(
    cur: &Standing,
    name: &OsStr,
    create: bool,
    owner: Option<(u32, u32)>,
    walk: &mut Walk,
) -> io::Result<Option<Standing>> {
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
                        // walk through the link refuses what this one made. Elsewhere it is the expected owner's.
                        let receiver = walk.trail.led_by().map(|&uid| (uid, SAME_GROUP)).or(owner);
                        if let Some(receiver) = receiver {
                            give_made_folder(cur.fd.as_raw_fd(), &cname, caller()?, receiver)?;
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
    let (cur, trail) = walk_to(path, create, owner, None)?;
    trail.end_at(|| cur.owner())?;
    if let Some((uid, _)) = owner {
        let found = fstat(cur.fd.as_raw_fd())?.uid;
        if found != uid && found != caller {
            return Err(Refusal::ForeignOwner { uid: found }.into_io_error());
        }
    }
    Ok(File::from(reopen_for_use(cur.fd.as_raw_fd())?))
}

/// [`Route::of`].
pub(super) fn route_of(path: &Path) -> io::Result<Route> {
    let mut route = Route::default();
    walk_to(path, false, None, Some(&mut route))?;
    Ok(route)
}

/// Walks `path` to its last folder, or, with a `route` to note, to the last one that is there: what is missing is then
/// counted and is no error.
fn walk_to(
    path: &Path,
    create: bool,
    owner: Option<(u32, u32)>,
    mut route: Option<&mut Route>,
) -> io::Result<(Standing, Trail<u32>)> {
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
        if let Some(missing) = route.as_mut().map(|route| &mut route.missing).filter(|n| **n > 0) {
            match step {
                Step::Parent => return Err(super::left_a_missing_folder()),
                Step::Name(_) => *missing += 1,
                Step::Root => unreachable!("only a link leads back to the root, and none is below a missing folder"),
            }
            continue;
        }
        match step {
            Step::Root => cur = Standing { fd: open_start("/")? },
            Step::Parent => {
                cur = Standing {
                    fd: open_dir_at(cur.fd.as_raw_fd(), &CString::new("..").expect("no NUL"))?,
                };
            }
            Step::Name(name) => match (descend(&cur, &name, create, owner, &mut walk), route.as_mut()) {
                (Ok(Some(next)), _) => cur = next,
                (Ok(None), _) => {}
                (Err(e), Some(route)) if e.kind() == io::ErrorKind::NotFound => route.missing = 1,
                (Err(e), _) => return Err(e),
            },
        }
        if let Some(route) = route.as_mut() {
            let here = fstat(cur.fd.as_raw_fd())?;
            route.through.push(super::FileId((here.dev, here.ino)));
        }
    }
    Ok((cur, walk.trail))
}

// Operations relative to a directory ----------------------------------------------------------------------------------

/// [`super::Dir::take_file`].
pub(super) fn take_file(dir: &File, name: &OsStr, owner: (u32, u32), mode: u32) -> io::Result<()> {
    let file = open_file(dir, name, OpenFile::Read).map_err(|err| refusal_of_unopenable(dir, name, err))?;
    let found = file.metadata()?;
    if found.nlink() > 1 {
        return Err(Refusal::SecondName.into_io_error());
    }
    if (found.uid(), found.gid()) != owner {
        // SAFETY: the descriptor is open for the call.
        check(unsafe { libc::fchown(file.as_raw_fd(), owner.0, owner.1) })?;
    }
    // After the owner: a file's owner can write a new list.
    access_list::clear(&file)?;
    file.set_permissions(std::fs::Permissions::from_mode((found.mode() | 0o600) & mode))
}

/// `err`, a failed [`OpenFile::Read`] of `name`, as the refusal of what is there if that is no regular file: a socket
/// fails the open itself, with an error that differs per platform.
fn refusal_of_unopenable(dir: &File, name: &OsStr, err: io::Error) -> io::Error {
    if Refusal::from_error(&err).is_some() {
        return err;
    }
    match kind_of(dir, name) {
        Ok(Some(kind)) => match OpenFile::Read.refusal_of(|| Ok(kind)) {
            Ok(Some(refusal)) => refusal.into_io_error(),
            Ok(None) | Err(_) => err,
        },
        Ok(None) | Err(_) => err,
    }
}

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

/// The directory `name` in `dir`, for use. An error for anything else at the name.
pub(super) fn open_child(dir: &File, name: &OsStr) -> io::Result<File> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    open_fd(dir.as_raw_fd(), &cstr(name)?, flags, 0).map(File::from)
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

/// One directory of a tree being removed: its open handle, the names not yet visited and the first failure below it.
struct Level {
    dir: File,
    name: OsString,
    pending: Vec<OsString>,
    failure: Option<io::Error>,
}

/// What a name in an open directory turned out to be.
enum Entered {
    /// A file or a link, now unlinked, or nothing.
    Gone,
    /// A directory, opened, closed to others and listed.
    Directory(Level),
}

/// Unlinks `name` in `parent` if it is not a directory; otherwise opens it, with no link followed, [closes](close) it
/// and only then lists it.
fn enter(
    parent: &File,
    name: &OsStr,
    list: &mut impl FnMut(&File) -> io::Result<Vec<OsString>>,
) -> io::Result<Entered> {
    let cname = cstr(name)?;
    if fstatat_nofollow(parent.as_raw_fd(), &cname)?.kind() != EntryKind::Directory {
        unlink(parent, name)?;
        return Ok(Entered::Gone);
    }
    let dir = File::from(open_fd(
        parent.as_raw_fd(),
        &cname,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        0,
    )?);
    close(&dir, 0o700).map_err(|not_closed| not_closed.error)?;
    let pending = list(&dir)?;
    Ok(Entered::Directory(Level {
        dir,
        name: name.to_owned(),
        pending,
        failure: None,
    }))
}

/// [`super::Dir::close_to_others`].
pub(super) fn close(dir: &File, mode: u32) -> Result<(), NotClosed> {
    debug_assert_eq!(mode & 0o022, 0, "a directory others may write is not closed to them");
    let mut changed = false;
    close_noting(dir, mode, &mut changed).map_err(|error| NotClosed { changed, error })
}

/// [`close`], with `changed` set once a step of it has changed the directory.
fn close_noting(dir: &File, mode: u32, changed: &mut bool) -> io::Result<()> {
    // SAFETY: geteuid and getegid take no arguments and cannot fail.
    let me = unsafe { (libc::geteuid(), libc::getegid()) };
    let found = fstat(dir.as_raw_fd())?;
    if (found.uid, found.gid) != me {
        // SAFETY: the descriptor is open for the call.
        check(unsafe { libc::fchown(dir.as_raw_fd(), me.0, me.1) })?;
        *changed = true;
    }
    *changed |= access_list::clear(dir)?;
    dir.set_permissions(std::fs::Permissions::from_mode(mode))?;
    *changed = true;
    // Until the list went, an entry of it could let someone take the directory back. They cannot give it to this
    // account again, so an owner that is right now stays right.
    match fstat(dir.as_raw_fd())?.uid {
        uid if uid == me.0 => Ok(()),
        uid => Err(Refusal::ForeignOwner { uid }.into_io_error()),
    }
}

/// `gone` for a name that is not there: a removal has nothing to do for it.
fn unless_gone<T>(result: io::Result<T>, gone: T) -> io::Result<T> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(gone),
        result => result,
    }
}

/// `name` in `dir` and, if it is a directory, everything below it. Each level is opened through its parent's handle
/// with no link followed, and one failing entry does not stop the others: the first failure is returned once the rest
/// were tried. The levels wait on the heap, one descriptor each, so a tree deeper than the process has descriptors
/// fails at an open, and the stack never grows with the depth.
pub(super) fn remove_tree(dir: &File, name: &OsStr) -> io::Result<()> {
    remove_tree_with(dir, name, names)
}

/// [`remove_tree`] with the listing of a directory handed in: a test sees there what the directory is when it is
/// listed, and can act right after as another process of the same account.
fn remove_tree_with(
    dir: &File,
    name: &OsStr,
    mut list: impl FnMut(&File) -> io::Result<Vec<OsString>>,
) -> io::Result<()> {
    let mut levels = match unless_gone(enter(dir, name, &mut list), Entered::Gone)? {
        Entered::Gone => return Ok(()),
        Entered::Directory(root) => vec![root],
    };
    loop {
        let Some(top) = levels.last_mut() else {
            return Ok(());
        };
        if let Some(entry) = top.pending.pop() {
            match unless_gone(enter(&top.dir, &entry, &mut list), Entered::Gone) {
                Ok(Entered::Gone) => {}
                Ok(Entered::Directory(level)) => levels.push(level),
                Err(e) => {
                    top.failure.get_or_insert(e);
                }
            }
            continue;
        }
        // Everything below this level was tried: remove it, if nothing below it failed.
        let Some(done) = levels.pop() else {
            return Ok(());
        };
        let outcome = match done.failure {
            Some(e) => Err(e),
            None => {
                let parent = levels.last().map_or(dir, |level| &level.dir);
                unless_gone(remove_dir(parent, &done.name), ())
            }
        };
        match levels.last_mut() {
            Some(parent) => {
                if let Err(e) = outcome {
                    parent.failure.get_or_insert(e);
                }
            }
            None => return outcome,
        }
    }
}

fn remove_dir(parent: &File, name: &OsStr) -> io::Result<()> {
    // SAFETY: the name is a valid NUL-terminated string and `parent` an open directory.
    check(unsafe { libc::unlinkat(parent.as_raw_fd(), cstr(name)?.as_ptr(), libc::AT_REMOVEDIR) }).map(|_| ())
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
    chown_best_effort(dir, owner);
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
