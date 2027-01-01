//! The owner and access list of a file or folder, given as SDDL text and set through an open handle.

use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;

use windows::core::{Owned, HSTRING, PCWSTR};
use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{
    AdjustTokenPrivileges, GetSecurityDescriptorOwner, ImpersonateSelf, LookupPrivilegeValueW, RevertToSelf,
    SecurityImpersonation, SetKernelObjectSecurity, DACL_SECURITY_INFORMATION, OBJECT_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_BACKUP_NAME,
    SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
};
use windows::Win32::Storage::FileSystem::{FILE_ACCESS_RIGHTS, WRITE_DAC, WRITE_OWNER};
use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

use super::link::Sid;
use super::{owner_sid, sid_bytes};

/// A security descriptor Windows allocated.
pub(super) struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    pub(super) fn parse(sddl: &str) -> io::Result<Descriptor> {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: the text outlives the call; `descriptor` receives an allocation that `Drop` frees.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(sddl),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        }?;
        Ok(Descriptor(descriptor))
    }

    pub(super) fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }

    fn owner(&self) -> io::Result<Option<Sid>> {
        let (mut owner, mut defaulted) = (PSID::default(), false.into());
        // SAFETY: `self.0` is a valid descriptor and both out-pointers are live locals.
        unsafe { GetSecurityDescriptorOwner(self.0, &mut owner, &mut defaulted) }?;
        // SAFETY: a set owner is a valid SID inside `self.0`, which is live.
        Ok((!owner.0.is_null()).then(|| unsafe { sid_bytes(owner) }))
    }

    /// Gives what `file` is open on, with `READ_CONTROL`, the list, and the owner if there is one. `reopen` opens it
    /// again with the rights that takes. An owner it has already is not set: an owner may always write the list, but
    /// not always the owner.
    ///
    /// `SetKernelObjectSecurity`, not `SetSecurityInfo`: that one also rewrites what a folder's contents inherit.
    pub(super) fn set_on(
        &self,
        file: &File,
        reopen: impl FnOnce(FILE_ACCESS_RIGHTS) -> io::Result<File>,
    ) -> io::Result<()> {
        let mut what = DACL_SECURITY_INFORMATION.0 | PROTECTED_DACL_SECURITY_INFORMATION.0;
        let mut rights = WRITE_DAC.0;
        if let Some(owner) = self.owner()? {
            if owner != owner_sid(file)? {
                what |= OWNER_SECURITY_INFORMATION.0;
                rights |= WRITE_OWNER.0;
            }
        }
        let file = reopen(FILE_ACCESS_RIGHTS(rights))?;
        // SAFETY: the handle is open for the call and `self.0` is a valid descriptor.
        unsafe { SetKernelObjectSecurity(HANDLE(file.as_raw_handle()), OBJECT_SECURITY_INFORMATION(what), self.0) }
            .map_err(io::Error::from)
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the parse for the caller to free, and freed once.
        unsafe { LocalFree(Some(HLOCAL(self.0 .0))) };
    }
}

/// Runs `f` with the backup and restore privileges enabled on this thread, if the process holds them: an elevated one
/// then reads, and gives away, a file or folder whose access list leaves it out. A process that holds neither runs `f`
/// as it is.
pub fn with_file_privileges<R>(f: impl FnOnce() -> R) -> io::Result<R> {
    /// Ends the thread's own token on every way out.
    struct Impersonation;
    impl Drop for Impersonation {
        fn drop(&mut self) {
            // SAFETY: takes no arguments.
            unsafe { RevertToSelf() }.expect("a thread that cannot drop the privileges must not go on with them");
        }
    }

    // SAFETY: takes a constant; the guard undoes it.
    unsafe { ImpersonateSelf(SecurityImpersonation) }?;
    let _impersonation = Impersonation;
    let mut token = HANDLE::default();
    // SAFETY: the pseudo handle of this thread is always valid; `token` is a live local.
    unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES, true, &mut token) }?;
    // SAFETY: the call above opened `token`, and nothing else owns it.
    let token = unsafe { Owned::new(token) };
    for name in [SE_BACKUP_NAME, SE_RESTORE_NAME] {
        let mut privileges = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            ..Default::default()
        };
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        // SAFETY: the name is a static wide string and the LUID a field of a live local.
        unsafe { LookupPrivilegeValueW(PCWSTR::null(), name, &mut privileges.Privileges[0].Luid) }?;
        // Succeeds without the privilege, which the thread then does without.
        // SAFETY: `token` is open with `TOKEN_ADJUST_PRIVILEGES` and `privileges` is live for the call.
        unsafe { AdjustTokenPrivileges(*token, false, Some(&privileges), 0, None, None) }?;
    }
    Ok(f())
}

#[cfg(test)]
#[path = "security_tests.rs"]
mod security_tests;
