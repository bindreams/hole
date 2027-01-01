//! Owner, mode and access list.

use std::ffi::{CStr, OsStr, OsString};
use std::io;
use std::os::unix::fs::MetadataExt;

use tun_engine::routing::failclosed::failclosed_state::{self, FailClosedState};
use tun_engine::routing::failclosed::lockdown_pf_state;
use util::dir::{access_list, Dir, NotClosed};
use util::versioned_file::{KeepOwner, VersionedFile};

use super::{files, files::OwnFile, FolderKind, Mismatch, Owner, ServiceFolder};
use crate::dir_ops;
use crate::liveness::BridgeLiveness;

/// The packet filter's records, and the boot's.
pub(super) const OF_THE_PLATFORM: &[(&str, OwnFile)] = &[
    (failclosed_state::STATE_FILE_NAME, OwnFile::CrashRecord),
    (lockdown_pf_state::STATE_FILE_NAME, OwnFile::CrashRecord),
    (crate::boot_session::macos::STATE_FILE_NAME, OwnFile::Setting),
];

/// The account the installed service runs as: root, as every command that writes in its folders does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAccount;

impl ServiceAccount {
    pub(super) fn installed() -> ServiceAccount {
        ServiceAccount
    }
}

/// Runs `f`: root needs no more to read or to give away a folder.
pub(super) fn privileged<R>(f: impl FnOnce() -> R) -> io::Result<R> {
    Ok(f())
}

/// An `io::Error` code is already the errno here.
pub(super) fn system_code(code: i32) -> u32 {
    code.unsigned_abs()
}

/// No program can keep a file from being renamed by having it open.
pub(super) fn means_held_open(_code: u32) -> bool {
    false
}

impl FolderKind {
    /// The mode Hole makes the folder with.
    fn mode(self) -> u32 {
        match self {
            FolderKind::State => 0o700,
            FolderKind::Logs => 0o755,
            FolderKind::Service(ServiceFolder::Root) => 0o755,
            FolderKind::Service(ServiceFolder::State) => 0o700,
            FolderKind::Service(ServiceFolder::Logs) => 0o755,
        }
    }
}

/// `S_ISVTX` on a folder being taken: Hole gives it to no folder of its own, so one with it is not right.
const BEING_TAKEN: u32 = 0o1000;

/// The bits a folder is judged by: set-user-ID and set-group-ID let no one change it.
const JUDGED: u32 = 0o1777;

/// Whether `mode` is the one Hole makes a folder with, or, for the other accounts, a stricter one: a umask cuts it.
fn as_made(mode: u32, made: u32) -> bool {
    mode & JUDGED & !made == 0 && mode & 0o700 == made & 0o700
}

fn ids(owner: Owner) -> (u32, u32) {
    // SAFETY: geteuid and getegid take no arguments and cannot fail.
    owner.unwrap_or_else(|| unsafe { (libc::geteuid(), libc::getegid()) })
}

pub(super) fn mismatch(folder: &Dir, kind: FolderKind, owner: Owner) -> io::Result<Option<Mismatch>> {
    let (uid, gid) = ids(owner);
    let trusted = [0, uid];
    // Before the owner and the mode, as `access::access_to` says.
    let list_lets_others_in = match kind.others_may_read() {
        true => access_list::lets_others_change(folder.file(), &trusted)?,
        false => access_list::lets_others_in(folder.file(), &trusted)?,
    };
    let found = folder.file().metadata()?;
    if found.uid() == uid && as_made(found.mode(), kind.mode()) && !list_lets_others_in {
        return Ok(None);
    }
    let list_lets_others_change =
        list_lets_others_in && (kind.others_may_read() || access_list::lets_others_change(folder.file(), &trusted)?);
    let others_could_change = could_be_changed(found.uid(), found.mode(), trusted) || list_lets_others_change;
    let ownership = |uid, gid, mode| match kind.is_unattended() {
        true => format!("{uid}:{gid} {}", mode_text(mode)),
        false => ownership(uid, gid, mode),
    };
    let (list, no_list) = match list_lets_others_in {
        true => (" with an access list that lets others in", " with no access list"),
        false => ("", ""),
    };
    Ok(Some(Mismatch {
        is: format!("{}{list}", ownership(found.uid(), found.gid(), found.mode())),
        should: format!("{}{no_list}", ownership(uid, gid, kind.mode())),
        others_could_change,
        administrators_unlisted: None,
    }))
}

/// Whether an account other than the `trusted` ones can change a folder with this owner and mode.
fn could_be_changed(uid: u32, mode: u32, trusted: [u32; 2]) -> bool {
    !trusted.contains(&uid) || mode & 0o022 != 0
}

/// `owner:group rwxr-xr-x`.
fn ownership(uid: u32, gid: u32, mode: u32) -> String {
    let user = name_or_number(user_name(uid), uid);
    let group = name_or_number(group_name(gid), gid);
    format!("{user}:{group} {}", mode_text(mode))
}

/// The name `looked_up` found for `id`, or the number: of an account that has none, or whose name cannot be looked up.
fn name_or_number(looked_up: io::Result<Option<String>>, id: u32) -> String {
    looked_up.ok().flatten().unwrap_or_else(|| id.to_string())
}

/// The mode as `ls -l` prints it, without the kind of file.
fn mode_text(mode: u32) -> String {
    let mut text: Vec<char> = (0..9)
        .map(|bit| match mode & (0o400 >> bit) {
            0 => '-',
            _ => ['r', 'w', 'x'][bit % 3],
        })
        .collect();
    if mode & 0o1000 != 0 {
        text[8] = if mode & 0o001 != 0 { 't' } else { 'T' };
    }
    text.into_iter().collect()
}

/// The name of the account `uid`, or `None` for one that has none.
fn user_name(uid: u32) -> io::Result<Option<String>> {
    // SAFETY: `passwd` is plain data, for which all zeroes is a value.
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    named(|buf, len| {
        let mut found = std::ptr::null_mut();
        // SAFETY: every pointer is live for the call, and `buf` is valid for `len` bytes.
        let rc = unsafe { libc::getpwuid_r(uid, &mut entry, buf, len, &mut found) };
        (rc, (!found.is_null()).then_some(entry.pw_name))
    })
}

/// The name of the group `gid`, or `None` for one that has none.
fn group_name(gid: u32) -> io::Result<Option<String>> {
    // SAFETY: `group` is plain data, for which all zeroes is a value.
    let mut entry: libc::group = unsafe { std::mem::zeroed() };
    named(|buf, len| {
        let mut found = std::ptr::null_mut();
        // SAFETY: every pointer is live for the call, and `buf` is valid for `len` bytes.
        let rc = unsafe { libc::getgrgid_r(gid, &mut entry, buf, len, &mut found) };
        (rc, (!found.is_null()).then_some(entry.gr_name))
    })
}

/// The name `look_up` finds with the buffer it is given: it returns the call's error number, and the name in the buffer.
fn named(
    mut look_up: impl FnMut(*mut libc::c_char, usize) -> (libc::c_int, Option<*mut libc::c_char>),
) -> io::Result<Option<String>> {
    let mut buf = vec![0u8; 1024];
    loop {
        match look_up(buf.as_mut_ptr().cast(), buf.len()) {
            (libc::ERANGE, _) => buf.resize(buf.len() * 2, 0),
            (0, None) => return Ok(None),
            // SAFETY: the call succeeded, so the name is a NUL-terminated string in `buf`, which is live.
            (0, Some(name)) => return Ok(Some(unsafe { CStr::from_ptr(name) }.to_string_lossy().into_owned())),
            (error, _) => return Err(io::Error::from_raw_os_error(error)),
        }
    }
}

/// Makes the folder `name` in `above`, from the start with the mode it keeps.
pub(super) fn make(above: &Dir, name: &OsStr, kind: FolderKind, owner: Owner) -> io::Result<()> {
    let made = above.create_dir(name, kind.mode())?;
    dir_ops::hand_over(&made, ids(owner), kind.mode())
        .map_err(|causes| io::Error::other(crate::unsafe_folders::list_causes(&causes)))
}

/// Takes off `folder` the flags that keep it from being changed.
pub(super) fn unfreeze(folder: &Dir) -> io::Result<()> {
    folder.clear_immutable()
}

/// [`unfreeze`] for what is at `name` in `folder`. `false` for a file that stays as it is, since it has a second name.
pub(super) fn unfreeze_file(folder: &Dir, name: &OsStr) -> io::Result<bool> {
    folder.clear_immutable_of(name)
}

/// [`Dir::rename_to_free`] also of what is kept from being changed, which it is again afterwards.
pub(super) fn rename_frozen_to_free(
    folder: &Dir,
    from: &OsStr,
    to: impl Fn(u64) -> OsString,
) -> io::Result<Option<OsString>> {
    folder.rename_immutable_to_free(from, to)
}

/// Leaves a record of Hole's own at `name` if one was set aside there, now or by a take that was cut off, and nothing else
/// leads to what it recorded: the block of an older version, whose rules have no label. The new one names no token, and
/// the next sweep loads the computer's own rules for it.
pub(super) fn replace_crash_record(folder: &Dir, name: &OsStr, owner: Owner) -> io::Result<()> {
    if name != OsStr::new(failclosed_state::STATE_FILE_NAME) {
        return Ok(());
    }
    if folder.kind_of(name)?.is_some() || !files::has_set_aside(folder, name)? {
        return Ok(());
    }
    VersionedFile::in_dir(folder)?
        .create_new(&FailClosedState::of_an_unknown_cover(), &KeepOwner)
        .map_err(io::Error::other)?;
    take_file(folder, name, owner, 0o600)
}

/// Gives a right `folder` to the service's account. That is root, as whoever runs this.
pub(super) fn give_to_the_service(_folder: &Dir, _kind: FolderKind, _account: &ServiceAccount) -> io::Result<()> {
    Ok(())
}

/// See [`give_to_the_service`].
pub(super) fn close_to_persons(_folder: &Dir, _kind: FolderKind, _account: &ServiceAccount) -> io::Result<()> {
    Ok(())
}

/// See [`give_to_the_service`].
pub(super) fn give_file_to_the_service(_folder: &Dir, _name: &OsStr, _account: &ServiceAccount) -> io::Result<()> {
    Ok(())
}

/// See [`give_to_the_service`].
pub(super) fn give_file_of_the_folders_owner(
    _folder: &Dir,
    _name: &OsStr,
    _account: &ServiceAccount,
) -> io::Result<()> {
    Ok(())
}

/// Whether this process owns `folder`.
pub(super) fn is_own(folder: &Dir) -> io::Result<bool> {
    Ok(folder.file().metadata()?.uid() == ids(None).0)
}

/// Runs `f`, which renames the lock file, while `lock` is held: whoever waits for it finds the name gone when they get
/// it, and starts over.
pub(super) fn while_renamed<R>(lock: Option<BridgeLiveness>, f: impl FnOnce() -> R) -> R {
    let done = f();
    drop(lock);
    done
}

/// Makes `folder` this process's alone, and not yet right.
pub(super) fn close(folder: &Dir) -> Result<(), NotClosed> {
    folder.close_to_others(0o700 | BEING_TAKEN)
}

/// Makes `folder` the owner's, as Hole makes it.
///
/// The owner first: a folder's owner can write a new list. A failed change of owner is an error here, which
/// [`Dir::secure`] only logs.
pub(super) fn open_up(folder: &Dir, kind: FolderKind, owner: Owner) -> io::Result<()> {
    let (uid, gid) = ids(owner);
    std::os::unix::fs::fchown(folder.file(), Some(uid), Some(gid))?;
    folder.clear_access_list()?;
    folder.secure(None, Some(kind.mode()))
}

/// Gives `folder` the mode Hole makes it with, if others lack a right that gives them. [`mismatch`] lets a stricter mode be,
/// as an administrator may have set it, or a umask cut it.
pub(super) fn open_to_readers(folder: &Dir, kind: FolderKind) -> io::Result<()> {
    match folder.file().metadata()?.mode() & kind.mode() == kind.mode() {
        true => Ok(()),
        false => folder.secure(None, Some(kind.mode())),
    }
}

pub(super) fn take_file(folder: &Dir, name: &OsStr, owner: Owner, mode: u32) -> io::Result<()> {
    folder.take_file(name, ids(owner), mode)
}

#[cfg(test)]
#[path = "macos_tests.rs"]
mod macos_tests;
