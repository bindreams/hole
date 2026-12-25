//! How the bridge writes the state files that hold a password: who owns them and who may read them.

use std::fs::File;
use std::io;

use util::dir::Dir;
use util::versioned_file::Placement;

/// Where the state files are written: the directory is handed to `owner` at 0700 (unix) or given the state DACL
/// (Windows, opened with the right to rewrite it), and each file is sealed through its own handle before the rename,
/// because the directory may belong to the interactive user.
pub(crate) struct SecretStatePlacement {
    pub(crate) owner: Option<(u32, u32)>,
}

impl Placement for SecretStatePlacement {
    fn owner(&self) -> Option<(u32, u32)> {
        self.owner
    }

    fn prepare_dir(&self, dir: &Dir) -> io::Result<()> {
        dir.secure(self.owner, Some(0o700))?;
        protect_dir(dir)
    }

    fn prepare_tmp(&self, tmp: &File) -> io::Result<()> {
        protect_file(tmp)
    }

    fn open_for_acl(&self) -> bool {
        true
    }
}

/// SDDL for the state directory and its files: SYSTEM + Administrators (from
/// [`crate::ipc::SDDL_BASE`]) plus this process's own user, since the unix ids of
/// `owner` say nothing about a Windows principal. Under the `--service` daemon that is
/// SYSTEM, so the extra ACE is redundant and harmless; under elevation it is the invoking
/// user, whose access the unix arm preserves via `fchown` and which a bare
/// SYSTEM+Administrators DACL would otherwise revoke on their own state dir.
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
fn state_sddl() -> String {
    match util::account::current_user_sid() {
        Ok(sid) => format!("{}(A;;GA;;;{sid})", crate::ipc::SDDL_BASE),
        Err(e) => {
            tracing::warn!(
                error = &e as &dyn std::error::Error,
                "could not resolve this process's user SID; state DACL is admin-only"
            );
            crate::ipc::SDDL_BASE.to_string()
        }
    }
}

/// `protect = true` is the load-bearing half: it detaches the object from its
/// parent's inheritance, which is what drops `C:\ProgramData`'s
/// `BUILTIN\Users` read ACE. Without it this call changes nothing that
/// matters.
#[cfg(windows)]
fn protect_dir(dir: &Dir) -> io::Result<()> {
    // `OICI` on every ACE: object- and container-inherit. Without it a
    // PROTECTED directory DACL leaves children inheriting NOTHING, so state
    // files written later by other modules (`bridge-routes.json`,
    // `bridge-lockdown.json`, the lock files) fall back to whatever default
    // the creating token supplies instead of the policy set here.
    let sddl = state_sddl().replace("(A;;", "(A;OICI;");
    // What is in the folder is changed only where someone else could get in through it: a folder a person named may hold
    // more than Hole's files.
    let private = crate::own_folders::lets_no_one_else_in(dir).unwrap_or_else(|e| {
        tracing::warn!(
            error = &e as &dyn std::error::Error,
            "could not tell who can use the state folder; its access list is applied to what is in it too"
        );
        false
    });
    if private {
        return dir.set_security(&sddl.replacen("D:", "D:P", 1));
    }
    crate::ipc::set_dacl_from_sddl_on_handle(dir.file(), &sddl, true)
}

/// The mode is the unix half of [`util::dir::Dir::secure`] and
/// [`util::dir::Dir::write_atomic`]; there is no ACL to set.
#[cfg(not(windows))]
fn protect_dir(_dir: &Dir) -> io::Result<()> {
    Ok(())
}

#[cfg(windows)]
fn protect_file(file: &File) -> io::Result<()> {
    crate::ipc::set_dacl_from_sddl_on_handle(file, &state_sddl(), true)
}

#[cfg(not(windows))]
fn protect_file(_file: &File) -> io::Result<()> {
    Ok(())
}
