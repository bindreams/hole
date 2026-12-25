//! Owner and access list.

use std::cell::OnceCell;
use std::ffi::OsStr;
use std::io;

use util::account::current_user_sid;
use util::dir::Dir;

use super::{FolderKind, Mismatch, Owner};
use crate::group;
use crate::liveness::BridgeLiveness;

mod access;
use access::{Access, Entry, Rights};

/// None besides those of every platform: the filters of the kill switch are the system's to list.
pub(super) const CRASH_RECORDS: &[&str] = &[];

const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
/// `CREATOR OWNER`: in a folder's list, whoever makes a file there, which only those the list lets in can do.
const CREATOR_OWNER: &str = "S-1-3-0";
/// `OWNER RIGHTS`: whoever owns the folder, and the owner is judged by itself.
const OWNER_RIGHTS: &str = "S-1-3-4";

/// Runs `f` with what lets an elevated process read, and take, a folder whose list leaves it out.
pub(super) fn privileged<R>(f: impl FnOnce() -> R) -> io::Result<R> {
    util::dir::with_file_privileges(f)
}

/// Whether the folder is right, for the account `me`: one of Hole's trusted accounts owns it and has full control of it,
/// and no other account may do more than its kind allows. `administrators` lists the members of that group; it is asked
/// for only when the list names an account that is none of the well-known ones. If they cannot be listed, such an account
/// is not trusted.
///
/// An entry that only what is made in the folder inherits counts too: Hole's files would carry it.
fn as_made(access: &Access, kind: FolderKind, me: &str, administrators: impl Fn() -> io::Result<Vec<String>>) -> bool {
    let members = OnceCell::new();
    let list_members = || {
        administrators().unwrap_or_else(|e| {
            tracing::warn!(
                error = &e as &dyn std::error::Error,
                "could not list the administrators; a folder one of them can use counts as open to others"
            );
            Vec::new()
        })
    };
    let trusted = |sid: &str| {
        [SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER, me].contains(&sid)
            || members.get_or_init(list_members).iter().any(|member| member == sid)
    };
    if !trusted(&access.owner) {
        return false;
    }
    let mut full_control = false;
    for Entry {
        sid,
        rights,
        only_inherited,
    } in &access.entries
    {
        if [CREATOR_OWNER, OWNER_RIGHTS].contains(&sid.as_str()) {
            continue;
        }
        let allowed = match rights {
            Rights::Read => kind.others_may_read(),
            Rights::Change | Rights::Full => false,
        };
        if allowed {
            continue;
        }
        if !trusted(sid) {
            return false;
        }
        full_control |= *rights == Rights::Full && !only_inherited;
    }
    full_control
}

pub(super) fn mismatch(folder: &Dir, kind: FolderKind, _owner: Owner) -> io::Result<Option<Mismatch>> {
    let access = Access::of(folder.file())?;
    let me = current_user_sid()?;
    if as_made(&access, kind, &me, group::administrators) && folder.lets_this_process_add()? {
        return Ok(None);
    }
    let made = Access {
        owner: me.clone(),
        entries: [SYSTEM, ADMINISTRATORS, &me]
            .map(|sid| Entry {
                sid: sid.to_owned(),
                rights: Rights::Full,
                only_inherited: false,
            })
            .into(),
        denied: Vec::new(),
    };
    Ok(Some(Mismatch {
        is: access.describe(group::account_name),
        should: made.describe(group::account_name),
    }))
}

/// Whether no account but the trusted ones has any access to `folder`.
pub(crate) fn lets_no_one_else_in(folder: &Dir) -> io::Result<bool> {
    let me = current_user_sid()?;
    Ok(as_made(
        &Access::of(folder.file())?,
        FolderKind::State,
        &me,
        group::administrators,
    ))
}

/// Full control for SYSTEM, Administrators and `me`, nothing for anyone else and nothing inherited. `flags` are the
/// entries' inheritance flags.
fn private_list(me: &str, flags: &str) -> String {
    [SYSTEM, ADMINISTRATORS, me]
        .iter()
        .fold("D:P".to_owned(), |list, sid| format!("{list}(A;{flags};FA;;;{sid})"))
}

/// Makes the folder `name` in `above`, from the start with the list it keeps.
pub(super) fn make(above: &Dir, name: &OsStr, _kind: FolderKind, _owner: Owner) -> io::Result<()> {
    above
        .create_dir(name, &private_list(&current_user_sid()?, "OICI"))
        .map(drop)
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
pub(super) fn close(folder: &Dir) -> io::Result<()> {
    let me = current_user_sid()?;
    folder.set_security(&format!("O:{me}D:P(A;;0x1e01ff;;;{me})"))
}

/// Gives `folder` the list Hole makes one with.
pub(super) fn open_up(folder: &Dir, _kind: FolderKind, _owner: Owner) -> io::Result<()> {
    let me = current_user_sid()?;
    folder.set_security(&format!("O:{me}{}", private_list(&me, "OICI")))
}

pub(super) fn take_file(folder: &Dir, name: &OsStr, _owner: Owner, _mode: u32) -> io::Result<()> {
    let me = current_user_sid()?;
    folder.take_file(name, &format!("O:{me}{}", private_list(&me, "")))
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
