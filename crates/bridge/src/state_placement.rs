//! How the bridge writes the state files that hold a password: who owns them and who may read them.

use std::fs::File;
use std::io;

use util::dir::Dir;
use util::versioned_file::Placement;

use crate::own_folders::{JudgedLock, StateAccount};

/// Where the state files are written: the directory is handed to `owner` at 0700 (unix) or given the state DACL
/// (Windows, opened with the right to rewrite it), and each file is sealed through its own handle before the rename,
/// because the directory may belong to the interactive user. Whom the DACL lets in follows from whose the folder is.
pub(crate) struct SecretStatePlacement {
    owner: Option<(u32, u32)>,
    account: StateAccount,
}

impl SecretStatePlacement {
    /// In a folder that was judged. `owner`: whose the files in it are (unix).
    pub(crate) fn in_folder(lock: &JudgedLock, owner: Option<(u32, u32)>) -> Self {
        Self {
            owner,
            account: lock.account().clone(),
        }
    }

    /// In the folder of the account this process runs as. That is every folder a running bridge writes in: the installed
    /// service runs as the service's account. A command in the service's folder has
    /// [`StateFolder::placement`](crate::state_folder::StateFolder::placement).
    pub(crate) const fn of_this_process(owner: Option<(u32, u32)>) -> Self {
        Self {
            owner,
            account: StateAccount::ThisProcess,
        }
    }
}

impl Placement for SecretStatePlacement {
    fn owner(&self) -> Option<(u32, u32)> {
        self.owner
    }

    fn prepare_dir(&self, dir: &Dir) -> io::Result<()> {
        dir.secure(self.owner, Some(0o700))?;
        protect_dir(dir, &self.account)
    }

    fn prepare_tmp(&self, tmp: &File) -> io::Result<()> {
        protect_file(tmp, &self.account)
    }

    fn open_for_acl(&self) -> bool {
        true
    }
}

/// [`private_list`](crate::own_folders::private_list) for the folder's `account`. This process's own user is asked for,
/// since the unix ids of `owner` say nothing about a Windows principal: a bare SYSTEM+Administrators DACL would revoke the
/// access of the person who runs an elevated bridge on their own state dir. The service's folder never names the person who
/// runs a command in it.
///
/// Deliberately NOT `crate::ipc::build_sddl`, which unconditionally grants the
/// `hole` GROUP full control — that group exists so non-admin users can reach
/// the IPC socket, and these files hold the shadowsocks password. Reusing it
/// would grant the secret to exactly the population this DACL excludes.
///
/// A failed SID lookup degrades to SYSTEM + Administrators rather than
/// failing the write: losing the owner's own access is recoverable (they are
/// an administrator in both run modes), leaving the password world-readable
/// is not.
#[cfg(windows)]
fn state_sddl(account: &StateAccount, flags: &str) -> String {
    let user = match account {
        StateAccount::Service(account) => Ok(account.0.clone()),
        StateAccount::ThisProcess => util::account::current_user_sid(),
    };
    if let Err(e) = &user {
        tracing::warn!(
            error = e as &dyn std::error::Error,
            "could not resolve this process's user SID; state DACL is admin-only"
        );
    }
    crate::own_folders::private_list(user.ok().as_deref(), flags)
}

/// `protect = true` is the load-bearing half: it detaches the object from its
/// parent's inheritance, which is what drops `C:\ProgramData`'s
/// `BUILTIN\Users` read ACE. Without it this call changes nothing that
/// matters.
#[cfg(windows)]
fn protect_dir(dir: &Dir, account: &StateAccount) -> io::Result<()> {
    // `OICI` on every ACE: object- and container-inherit. Without it a
    // PROTECTED directory DACL leaves children inheriting NOTHING, so state
    // files written later by other modules (`bridge-routes.json`,
    // `bridge-lockdown.json`, the lock files) fall back to whatever default
    // the creating token supplies instead of the policy set here.
    let sddl = state_sddl(account, "OICI");
    // What is in the folder is changed only where someone else could get in through it: a folder a person named may hold
    // more than Hole's files.
    let private = match account {
        // Its lock is held since it was judged right.
        StateAccount::Service(_) => true,
        StateAccount::ThisProcess => crate::own_folders::lets_no_one_else_in(dir).unwrap_or_else(|e| {
            tracing::warn!(
                error = &e as &dyn std::error::Error,
                "could not tell who can use the state folder; its access list is applied to what is in it too"
            );
            false
        }),
    };
    if private {
        return dir.set_security(&sddl);
    }
    crate::ipc::set_dacl_from_sddl_on_handle(dir.file(), &sddl, true)
}

/// The mode is the unix half of [`util::dir::Dir::secure`] and
/// [`util::dir::Dir::write_atomic`]; there is no ACL to set.
#[cfg(not(windows))]
fn protect_dir(_dir: &Dir, _account: &StateAccount) -> io::Result<()> {
    Ok(())
}

#[cfg(windows)]
fn protect_file(file: &File, account: &StateAccount) -> io::Result<()> {
    crate::ipc::set_dacl_from_sddl_on_handle(file, &state_sddl(account, ""), true)
}

#[cfg(not(windows))]
fn protect_file(_file: &File, _account: &StateAccount) -> io::Result<()> {
    Ok(())
}
