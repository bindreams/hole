//! Owner and access list.

use std::cell::OnceCell;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;

use ::windows::Win32::Foundation::ERROR_SHARING_VIOLATION;
use util::account::current_user_sid;
use util::dir::{Dir, EntryKind, NotClosed, OpenFile, ADMINISTRATORS, SYSTEM, SYSTEM_ACCOUNTS};

use super::{files::OwnFile, FolderKind, Mismatch, Owner, ServiceFolder};
use crate::group;
use crate::liveness::BridgeLiveness;
use crate::unsafe_folders::FolderError;

mod access;
use access::{Access, Entry, Rights};

/// None besides those of every platform: the filters of the kill switch are the system's to list, and the boot's record is
/// in the registry.
pub(super) const OF_THE_PLATFORM: &[(&str, OwnFile)] = &[];

/// `CREATOR OWNER`: in a folder's list, whoever makes a file there, which only those the list lets in can do.
const CREATOR_OWNER: &str = "S-1-3-0";
/// `OWNER RIGHTS`: whoever owns the folder, and the owner is judged by itself.
const OWNER_RIGHTS: &str = "S-1-3-4";

/// The account the installed service runs as, by SID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAccount(pub(crate) String);

impl ServiceAccount {
    pub(super) fn installed() -> ServiceAccount {
        ServiceAccount(SYSTEM.sid.to_owned())
    }
}

/// Runs `f` with what lets an elevated process read, and take, a folder whose list leaves it out.
pub(super) fn privileged<R>(f: impl FnOnce() -> R) -> io::Result<R> {
    util::dir::with_file_privileges(f)
}

/// The Win32 code in `code`: the `windows` bindings' errors hold an `HRESULT`.
pub(super) fn system_code(code: i32) -> u32 {
    crate::service_scm::call_error::win32_code_of_hresult(code)
}

/// Whether `code` says that a program has the file open and does not share it for a rename.
pub(super) fn means_held_open(code: u32) -> bool {
    code == ERROR_SHARING_VIOLATION.0
}

/// Whether it changes nothing that other accounts can add files and folders. The installed service's outer folders
/// inherit that right from `ProgramData`: it is taken away, but nothing in them was open to a change.
fn adding_changes_nothing(kind: FolderKind) -> bool {
    match kind {
        FolderKind::State => false,
        FolderKind::Logs => false,
        FolderKind::Service(ServiceFolder::Root) => true,
        FolderKind::Service(ServiceFolder::State) => false,
        FolderKind::Service(ServiceFolder::Logs) => true,
    }
}

/// The answer of [`as_made`].
struct Verdict {
    right: bool,
    /// [`Mismatch::others_could_change`].
    others_can_change: bool,
    /// Why the administrators could not be listed. An account that may be one of them was then not trusted, and the
    /// folder is not right.
    administrators_unlisted: Option<io::Error>,
}

/// Whether the folder is right, for the account `me`: one of Hole's trusted accounts owns it and has full control of it,
/// and no other account may do more than its kind allows. `administrators` lists the members of that group; it is asked
/// for only when the list names an account that is none of the well-known ones. If they cannot be listed, such an account
/// is not trusted.
///
/// An entry that only what is made in the folder inherits counts too: Hole's files would carry it.
fn as_made(
    access: &Access,
    kind: FolderKind,
    me: &str,
    administrators: impl Fn() -> io::Result<Vec<String>>,
) -> Verdict {
    let members = OnceCell::new();
    let trusted = |sid: &str| {
        sid == me
            || SYSTEM_ACCOUNTS.iter().any(|account| account.sid == sid)
            || matches!(members.get_or_init(&administrators), Ok(members) if members.iter().any(|member| member == sid))
    };
    let others = others_rights(access, trusted);
    // An account that may be an administrator, and could not be told to be one, counts as another.
    let can_change = |rights| match rights {
        Rights::Read => false,
        Rights::Add => !adding_changes_nothing(kind),
        Rights::Change | Rights::Full => true,
    };
    let others_can_change = others.own || others.most.is_some_and(can_change);
    Verdict {
        right: !others.own && others.most.is_none_or(|most| allows(kind, most)) && has_full_control(access, trusted),
        others_can_change,
        administrators_unlisted: members.into_inner().and_then(Result::err),
    }
}

/// Whether an account that is not trusted may have `rights` in a folder of the kind.
fn allows(kind: FolderKind, rights: Rights) -> bool {
    match rights {
        Rights::Read => kind.others_may_read(),
        Rights::Add | Rights::Change | Rights::Full => false,
    }
}

/// What the accounts that are not trusted have.
struct OthersRights {
    /// One of them owns the folder.
    own: bool,
    most: Option<Rights>,
}

/// The entries of `access` that give an account something.
fn of_accounts(access: &Access) -> impl Iterator<Item = &Entry> {
    let accounts = |entry: &&Entry| ![CREATOR_OWNER, OWNER_RIGHTS].contains(&entry.sid.as_str());
    access.entries.iter().filter(accounts)
}

fn others_rights(access: &Access, trusted: impl Fn(&str) -> bool) -> OthersRights {
    let others = of_accounts(access).filter(|entry| !trusted(&entry.sid));
    OthersRights {
        own: !trusted(&access.owner),
        most: others.map(|entry| entry.rights).max(),
    }
}

/// Whether a trusted account has full control of the folder itself.
fn has_full_control(access: &Access, trusted: impl Fn(&str) -> bool) -> bool {
    of_accounts(access).any(|entry| entry.rights == Rights::Full && !entry.only_inherited && trusted(&entry.sid))
}

pub(super) fn mismatch(folder: &Dir, kind: FolderKind, _owner: Owner) -> io::Result<Option<Mismatch>> {
    let access = Access::of(folder.file())?;
    let me = current_user_sid()?;
    let verdict = as_made(&access, kind, &me, group::administrators);
    if verdict.right && folder.lets_this_process_add()? {
        return Ok(None);
    }
    let made = Access {
        owner: me.clone(),
        entries: [SYSTEM.sid, ADMINISTRATORS.sid, &me]
            .map(|sid| Entry {
                sid: sid.to_owned(),
                rights: Rights::Full,
                only_inherited: false,
            })
            .into(),
        denied: Vec::new(),
    };
    let name = |sid: &str| match kind.is_unattended() {
        true => Ok(sid.to_owned()),
        false => group::account_name(sid),
    };
    Ok(Some(Mismatch {
        is: access.describe(name),
        should: made.describe(name),
        others_could_change: verdict.others_can_change,
        administrators_unlisted: verdict.administrators_unlisted.map(FolderError::from),
    }))
}

/// Whether `folder` is right as a state folder: a trusted account owns it and has full control, and no other account has
/// any access.
pub(crate) fn lets_no_one_else_in(folder: &Dir) -> io::Result<bool> {
    Ok(judged_as_private(folder.file())?.right)
}

/// Whether an account that is not trusted can change `file`, a file or a folder, or what is in the folder.
pub(crate) fn others_can_change(file: &File) -> io::Result<bool> {
    Ok(judged_as_private(file)?.others_can_change)
}

fn judged_as_private(file: &File) -> io::Result<Verdict> {
    let me = current_user_sid()?;
    let verdict = as_made(&Access::of(file)?, FolderKind::State, &me, group::administrators);
    if let Some(e) = &verdict.administrators_unlisted {
        tracing::warn!(
            error = e as &dyn std::error::Error,
            "could not list the administrators; what one of them can use counts as open to others"
        );
    }
    Ok(verdict)
}

/// The access list of a state folder and of the files Hole keeps in it: full control for SYSTEM, Administrators and
/// `user`, nothing for anyone else and nothing inherited. SYSTEM as the `user` gets no second entry. `flags` are the
/// entries' inheritance flags.
pub(crate) fn private_list(user: Option<&str>, flags: &str) -> String {
    [SYSTEM.sid, ADMINISTRATORS.sid]
        .into_iter()
        .chain(user.filter(|user| *user != SYSTEM.sid))
        .fold("D:P".to_owned(), |list, sid| format!("{list}(A;{flags};FA;;;{sid})"))
}

/// The access list Hole makes a folder with. `user` has full control, as the system's accounts have.
fn made_list(kind: FolderKind, user: Option<&str>) -> String {
    let list = private_list(user, "OICI");
    match kind {
        FolderKind::State => list,
        FolderKind::Logs => list,
        FolderKind::Service(ServiceFolder::State) => list,
        // Every account may read, as in the folder that `ProgramData` makes.
        FolderKind::Service(ServiceFolder::Logs) => format!("{list}(A;OICI;0x1200a9;;;BU)"),
        FolderKind::Service(ServiceFolder::Root) => format!("{list}(A;OICI;0x1200a9;;;BU)"),
    }
}

/// Makes the folder `name` in `above`, from the start with the list it keeps. A folder of the service's is the service's,
/// whoever makes it, if this process is elevated: no other can make one for another account.
pub(super) fn make(above: &Dir, name: &OsStr, kind: FolderKind, _owner: Owner) -> io::Result<()> {
    let for_the_service = matches!(kind, FolderKind::Service(_)) && stepstool::is_privileged();
    let security = match for_the_service {
        true => of_the_service(kind, &ServiceAccount::installed()),
        false => made_list(kind, Some(&current_user_sid()?)),
    };
    above.create_dir(name, &security).map(drop)
}

/// The owner and the access list of a folder of the service's: its account, and no entry for a person.
fn of_the_service(kind: FolderKind, account: &ServiceAccount) -> String {
    format!("O:{}{}", account.0, made_list(kind, Some(&account.0)))
}

/// Windows has no flag that keeps an administrator from changing a folder.
pub(super) fn unfreeze(_folder: &Dir) -> io::Result<()> {
    Ok(())
}

/// See [`unfreeze`]: a read-only file can be renamed.
pub(super) fn unfreeze_file(_folder: &Dir, _name: &OsStr) -> io::Result<bool> {
    Ok(true)
}

/// See [`unfreeze_file`].
pub(super) fn rename_frozen_to_free(
    folder: &Dir,
    from: &OsStr,
    to: impl Fn(u64) -> OsString,
) -> io::Result<Option<OsString>> {
    folder.rename_to_free(from, to)
}

/// None is missed: the filters of the kill switch are the system's to list.
pub(super) fn replace_crash_record(_folder: &Dir, _name: &OsStr, _owner: Owner) -> io::Result<()> {
    Ok(())
}

/// Gives a right `folder` the list of the service's `account`. It keeps its owner.
pub(super) fn close_to_persons(folder: &Dir, kind: FolderKind, account: &ServiceAccount) -> io::Result<()> {
    if is_right_for_the_service(folder, kind, account)? {
        return Ok(());
    }
    folder.set_security(&made_list(kind, Some(&account.0)))
}

/// Gives a right `folder` to the service's `account`, without the entry of a person: the service cannot always tell that
/// they are an administrator. A folder that is right without that entry is left as it is.
pub(super) fn give_to_the_service(folder: &Dir, kind: FolderKind, account: &ServiceAccount) -> io::Result<()> {
    if is_right_for_the_service(folder, kind, account)? {
        return Ok(());
    }
    folder.set_security(&of_the_service(kind, account))
}

/// Gives the file `name` the list of the service's `account`. It keeps its owner.
pub(super) fn give_file_to_the_service(folder: &Dir, name: &OsStr, account: &ServiceAccount) -> io::Result<()> {
    folder.take_file(name, &private_list(Some(&account.0), ""))
}

/// Gives the file `name` to the service's `account` if it is the folder's owner's: the service reads such a file only
/// while they own the folder too. A file of anyone else's stays theirs, and unread.
pub(super) fn give_file_of_the_folders_owner(folder: &Dir, name: &OsStr, account: &ServiceAccount) -> io::Result<()> {
    let give = || {
        // Nothing reads anything but a file, whoever owns the folder.
        if folder.kind_of(name)? != Some(EntryKind::File) {
            return Ok(());
        }
        let owner = Access::of(&folder.open_file(name, OpenFile::Read)?)?.owner;
        if owner == account.0 || owner != Access::of(folder.file())?.owner {
            return Ok(());
        }
        folder.take_file(name, &format!("O:{}{}", account.0, private_list(Some(&account.0), "")))
    };
    match give() {
        Err(e) if e.kind() == io::ErrorKind::NotFound || util::dir::is_deleted(&e) => Ok(()),
        given => given,
    }
}

/// Whether `folder` is right to the service, which runs as `account` and may be unable to list the administrators.
pub(super) fn is_right_for_the_service(folder: &Dir, kind: FolderKind, account: &ServiceAccount) -> io::Result<bool> {
    Ok(is_right_without_a_person(&Access::of(folder.file())?, kind, account))
}

/// Whether the folder is right when only `account` and the system's own accounts are trusted.
fn is_right_without_a_person(access: &Access, kind: FolderKind, account: &ServiceAccount) -> bool {
    as_made(access, kind, &account.0, || Ok(Vec::new())).right
}

#[cfg(test)]
pub(super) fn owner_sid(file: &std::fs::File) -> io::Result<String> {
    Ok(Access::of(file)?.owner)
}

/// Whether this process's account owns `folder`.
pub(super) fn is_own(folder: &Dir) -> io::Result<bool> {
    Ok(Access::of(folder.file())?.owner == current_user_sid()?)
}

/// Runs `f`, which renames the lock file, with `lock` let go: Windows renames no locked file, whoever holds the lock.
pub(super) fn while_renamed<R>(lock: Option<BridgeLiveness>, f: impl FnOnce() -> R) -> R {
    drop(lock);
    f()
}

/// Makes `folder` this account's alone, and not yet right: with every right but to delete it, so not full control.
pub(super) fn close(folder: &Dir) -> Result<(), NotClosed> {
    current_user_sid()
        .and_then(|me| folder.set_security(&format!("O:{me}D:P(A;;0x1e01ff;;;{me})")))
        // Owner and list are set in one step.
        .map_err(|error| NotClosed { changed: false, error })
}

/// Gives `folder` the list Hole makes one with.
pub(super) fn open_up(folder: &Dir, kind: FolderKind, _owner: Owner) -> io::Result<()> {
    let me = current_user_sid()?;
    folder.set_security(&format!("O:{me}{}", made_list(kind, Some(&me))))
}

/// The folder holds nothing here that others are to read.
pub(super) fn open_to_readers(_folder: &Dir, _kind: FolderKind) -> io::Result<()> {
    Ok(())
}

pub(super) fn take_file(folder: &Dir, name: &OsStr, _owner: Owner, _mode: u32) -> io::Result<()> {
    let me = current_user_sid()?;
    folder.take_file(name, &format!("O:{me}{}", private_list(Some(&me), "")))
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
