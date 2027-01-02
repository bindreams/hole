//! A file's Windows access list, read back as text, for the tests that assert who a file admits; and that of a process
//! or its token, set from text, for the tests of a process the caller may not open, read or end.

use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows::core::{HSTRING, PWSTR};
use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    GetNamedSecurityInfoW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{SetKernelObjectSecurity, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};

/// Read `path`'s DACL back as an SDDL string: the protected flag shows up as `D:P` and each ACE as a
/// `(A;;...;SID)` clause.
pub(crate) fn dacl_sddl(path: &Path) -> String {
    let wide = HSTRING::from(path.as_os_str());
    let mut psd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `wide` outlives the call; `psd` is an out-param Windows fills
    // with a LocalAlloc'd descriptor that `descriptor_sddl` frees. The None
    // out-params are documented as optional.
    unsafe {
        GetNamedSecurityInfoW(
            &wide,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            &mut psd,
        )
        .ok()
        .expect("GetNamedSecurityInfoW failed");
    }
    // SAFETY: `psd` is a valid LocalAlloc'd descriptor from the call above, handed over to be freed.
    unsafe { descriptor_sddl(psd) }
}

/// `sddl` as Windows itself prints it. Windows prints some SIDs as two-letter aliases (`SY`, `BA`, and `LA` for a
/// machine's built-in Administrator), so a string built from SIDs is compared with one read back only after both
/// went through the same printer.
pub(crate) fn printed_sddl(sddl: &str) -> String {
    let wide = HSTRING::from(sddl);
    let mut psd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `wide` outlives the call; `psd` is an out-param Windows fills
    // with a LocalAlloc'd descriptor that `descriptor_sddl` frees.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(&wide, SDDL_REVISION_1, &mut psd, None)
            .expect("ConvertStringSecurityDescriptorToSecurityDescriptorW failed");
    }
    // SAFETY: `psd` is a valid LocalAlloc'd descriptor from the call above, handed over to be freed.
    unsafe { descriptor_sddl(psd) }
}

/// `SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION` on a process for everyone: enough to hold it, and not to ask it
/// which file it runs or to end it.
pub(crate) const HELD_BUT_NOT_ASKED: &str = "D:(A;;0x101000;;;WD)";

/// `PROCESS_QUERY_LIMITED_INFORMATION` on a process for everyone: enough to open it, and not to wait for it.
pub(crate) const ASKED_BUT_NOT_HELD: &str = "D:(A;;0x1000;;;WD)";

/// No access for anyone but the owner's own `READ_CONTROL | WRITE_DAC`.
pub(crate) const NO_ACCESS: &str = "D:";

/// Replaces the DACL of `object`, a handle with `WRITE_DAC`, with the one in `sddl`.
pub(crate) fn set_object_dacl(object: &impl AsRawHandle, sddl: &str) {
    let wide = HSTRING::from(sddl);
    let mut psd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `wide` outlives the call; `psd` is an out-param Windows fills with a LocalAlloc'd descriptor freed below.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(&wide, SDDL_REVISION_1, &mut psd, None)
            .expect("ConvertStringSecurityDescriptorToSecurityDescriptorW failed");
    }
    // SAFETY: `object` is a live handle and `psd` the valid descriptor from the call above.
    let set = unsafe { SetKernelObjectSecurity(HANDLE(object.as_raw_handle()), DACL_SECURITY_INFORMATION, psd) };
    // SAFETY: `psd` came from LocalAlloc in the call above and nothing else frees it.
    unsafe {
        let _ = LocalFree(Some(HLOCAL(psd.0)));
    }
    set.expect("SetKernelObjectSecurity failed");
}

/// The DACL of `object`, a handle with `READ_CONTROL`, as [`dacl_sddl`] gives a file's.
pub(crate) fn object_dacl_sddl(object: &impl AsRawHandle) -> String {
    let mut psd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `object` is a live handle; `psd` is an out-param Windows fills with a LocalAlloc'd descriptor that
    // `descriptor_sddl` frees. The None out-params are documented as optional.
    unsafe {
        GetSecurityInfo(
            HANDLE(object.as_raw_handle()),
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            Some(&mut psd),
        )
        .ok()
        .expect("GetSecurityInfo failed");
        descriptor_sddl(psd)
    }
}

/// One entry of an access list in SDDL: `(type;flags;rights;;;trustee)`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Ace {
    pub(crate) kind: String,
    pub(crate) flags: String,
    pub(crate) rights: String,
    pub(crate) trustee: String,
}

impl Ace {
    /// Whether the entry came from the folder, not from whoever set this file's list (`ID` among its flags).
    pub(crate) fn is_inherited(&self) -> bool {
        self.flags.contains("ID")
    }
}

/// The entries of the DACL in `sddl`, in order.
pub(crate) fn aces(sddl: &str) -> Vec<Ace> {
    sddl.split('(')
        .skip(1)
        .map(|entry| {
            let entry = entry.split(')').next().expect("split yields a first piece");
            let fields: Vec<&str> = entry.split(';').collect();
            assert_eq!(fields.len(), 6, "not an access-list entry: ({entry}) in {sddl}");
            Ace {
                kind: fields[0].to_owned(),
                flags: fields[1].to_owned(),
                rights: fields[2].to_owned(),
                trustee: fields[5].to_owned(),
            }
        })
        .collect()
}

/// The DACL of `psd` as SDDL; frees `psd`.
///
/// # Safety
///
/// `psd` is a valid security descriptor that Windows allocated with `LocalAlloc` and that nothing else frees.
unsafe fn descriptor_sddl(psd: PSECURITY_DESCRIPTOR) -> String {
    let mut out = PWSTR::null();
    // SAFETY: `psd` is valid by the caller's contract; `out` receives a LocalAlloc'd string freed below.
    unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            psd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut out,
            None,
        )
        .expect("ConvertSecurityDescriptorToStringSecurityDescriptorW failed");
    }
    // SAFETY: `out` is a NUL-terminated wide string owned by us until LocalFree.
    let sddl = unsafe { out.to_string().expect("SDDL string was not valid UTF-16") };
    // SAFETY: both pointers came from LocalAlloc, `out` in the call above and `psd` by the caller's contract.
    unsafe {
        let _ = LocalFree(Some(HLOCAL(out.0.cast())));
        let _ = LocalFree(Some(HLOCAL(psd.0)));
    }
    sddl
}
