//! Owner and access list.

use std::cell::OnceCell;
use std::ffi::OsStr;
use std::io;

use util::account::current_user_sid;
use util::dir::{Dir, NotClosed, ADMINISTRATORS, SYSTEM, SYSTEM_ACCOUNTS};

use super::{FolderKind, Mismatch, Owner};
use crate::group;
use crate::liveness::BridgeLiveness;
use crate::unsafe_folders::FolderError;

mod access;
use access::{Access, Entry, Rights};

/// None besides those of every platform: the filters of the kill switch are the system's to list.
pub(super) const CRASH_RECORDS: &[&str] = &[];

/// `CREATOR OWNER`: in a folder's list, whoever makes a file there, which only those the list lets in can do.
const CREATOR_OWNER: &str = "S-1-3-0";
/// `OWNER RIGHTS`: whoever owns the folder, and the owner is judged by itself.
const OWNER_RIGHTS: &str = "S-1-3-4";

/// Runs `f` with what lets an elevated process read, and take, a folder whose list leaves it out.
pub(super) fn privileged<R>(f: impl FnOnce() -> R) -> io::Result<R> {
    util::dir::with_file_privileges(f)
}

/// The answer of [`as_made`].
struct Verdict {
    right: bool,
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
    let right = only_trusted_accounts_control(access, kind, trusted);
    Verdict {
        right,
        administrators_unlisted: members.into_inner().and_then(Result::err),
    }
}

/// [`as_made`], given which accounts are trusted.
fn only_trusted_accounts_control(access: &Access, kind: FolderKind, trusted: impl Fn(&str) -> bool) -> bool {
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
    Ok(Some(Mismatch {
        is: access.describe(group::account_name),
        should: made.describe(group::account_name),
        administrators_unlisted: verdict.administrators_unlisted.map(FolderError::from),
    }))
}

/// Whether `folder` is right as a state folder: a trusted account owns it and has full control, and no other account has
/// any access.
pub(crate) fn lets_no_one_else_in(folder: &Dir) -> io::Result<bool> {
    let me = current_user_sid()?;
    let verdict = as_made(
        &Access::of(folder.file())?,
        FolderKind::State,
        &me,
        group::administrators,
    );
    if let Some(e) = &verdict.administrators_unlisted {
        tracing::warn!(
            error = e as &dyn std::error::Error,
            "could not list the administrators; a folder one of them can use counts as open to others"
        );
    }
    Ok(verdict.right)
}

/// The access list of a state folder and of the files Hole keeps in it: full control for SYSTEM, Administrators and
/// `user`, nothing for anyone else and nothing inherited. `flags` are the entries' inheritance flags.
pub(crate) fn private_list(user: Option<&str>, flags: &str) -> String {
    [SYSTEM.sid, ADMINISTRATORS.sid]
        .into_iter()
        .chain(user)
        .fold("D:P".to_owned(), |list, sid| format!("{list}(A;{flags};FA;;;{sid})"))
}

/// Makes the folder `name` in `above`, from the start with the list it keeps.
pub(super) fn make(above: &Dir, name: &OsStr, _kind: FolderKind, _owner: Owner) -> io::Result<()> {
    above
        .create_dir(name, &private_list(Some(&current_user_sid()?), "OICI"))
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
pub(super) fn close(folder: &Dir) -> Result<(), NotClosed> {
    current_user_sid()
        .and_then(|me| folder.set_security(&format!("O:{me}D:P(A;;0x1e01ff;;;{me})")))
        // Owner and list are set in one step.
        .map_err(|error| NotClosed { changed: false, error })
}

/// Gives `folder` the list Hole makes one with.
pub(super) fn open_up(folder: &Dir, _kind: FolderKind, _owner: Owner) -> io::Result<()> {
    let me = current_user_sid()?;
    folder.set_security(&format!("O:{me}{}", private_list(Some(&me), "OICI")))
}

pub(super) fn take_file(folder: &Dir, name: &OsStr, _owner: Owner, _mode: u32) -> io::Result<()> {
    let me = current_user_sid()?;
    folder.take_file(name, &format!("O:{me}{}", private_list(Some(&me), "")))
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
