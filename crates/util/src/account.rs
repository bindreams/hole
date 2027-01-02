//! The account this process runs as, as Windows names it: by SID.

use std::io;

use windows::core::{Owned, PWSTR};
use windows::Win32::Foundation::{LocalFree, ERROR_INVALID_OWNER, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{
    GetLengthSid, GetTokenInformation, SetTokenInformation, TokenOwner, TokenUser, PSID, TOKEN_ADJUST_DEFAULT,
    TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::dir::ADMINISTRATORS;

/// The SID of the user this process runs as, as bytes. An elevated process has the user's own, though the files it
/// makes belong to Administrators.
pub(crate) fn current_user() -> io::Result<Vec<u8>> {
    let mut token = HANDLE::default();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle that needs no close; `token` is a live local.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .map_err(|e| io::Error::other(format!("OpenProcessToken failed: {e}")))?;
    // SAFETY: the call above opened `token`, and nothing else owns it.
    let token = unsafe { Owned::new(token) };

    let mut len = 0u32;
    // Expected to fail with ERROR_INSUFFICIENT_BUFFER: it only fills in `len`.
    // SAFETY: passing no buffer with length zero is the documented way to query the size.
    let _ = unsafe { GetTokenInformation(*token, TokenUser, None, 0, &mut len) };

    // `u64`, not `u8`: `TOKEN_USER` has pointer alignment.
    let words = (len as usize).div_ceil(size_of::<u64>()).max(1);
    let mut buf = vec![0u64; words];
    // SAFETY: `buf` is at least `len` bytes, the size the call above reported.
    unsafe { GetTokenInformation(*token, TokenUser, Some(buf.as_mut_ptr().cast()), len, &mut len) }
        .map_err(|e| io::Error::other(format!("GetTokenInformation(TokenUser) failed: {e}")))?;

    // SAFETY: on success the buffer holds a `TOKEN_USER`, whose SID is valid and points into the same buffer.
    let sid = unsafe {
        let sid = (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        std::slice::from_raw_parts(sid.0.cast::<u8>(), GetLengthSid(sid) as usize)
    };
    Ok(sid.to_vec())
}

/// From now on, what this process makes belongs to Administrators, if the process is elevated. Windows does that by
/// itself only behind a UAC prompt: with UAC off, or for the built-in Administrator, it belongs to the person, and the
/// service reads no person's file in its folders.
pub fn make_files_as_administrators() -> io::Result<()> {
    // SAFETY: a `SystemAccount` holds a valid SID.
    match unsafe { set_default_owner(ADMINISTRATORS.bytes()) } {
        // Not elevated.
        Err(e) if e.code() == ERROR_INVALID_OWNER.to_hresult() => Ok(()),
        set => Ok(set?),
    }
}

/// From now on, what this process and its children make belongs to the person, as it does with UAC off.
#[cfg(any(test, feature = "test-support"))]
pub fn make_files_as_the_person() -> io::Result<()> {
    let person = current_user()?;
    // SAFETY: `current_user` returns a valid SID.
    Ok(unsafe { set_default_owner(&person) }?)
}

/// # Safety
///
/// `owner` is a valid SID.
unsafe fn set_default_owner(owner: &[u8]) -> windows::core::Result<()> {
    let mut token = HANDLE::default();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle that needs no close; `token` is a live local.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_DEFAULT, &mut token) }?;
    // SAFETY: the call above opened `token`, and nothing else owns it.
    let token = unsafe { Owned::new(token) };
    // Windows refuses a SID that does not start at a multiple of four.
    let mut sid = vec![0u32; owner.len().div_ceil(size_of::<u32>())];
    // SAFETY: `sid` has room for `owner`, and the two do not overlap.
    unsafe { std::ptr::copy_nonoverlapping(owner.as_ptr(), sid.as_mut_ptr().cast::<u8>(), owner.len()) };
    let owner = TOKEN_OWNER {
        Owner: PSID(sid.as_mut_ptr().cast()),
    };
    // SAFETY: `owner` is a `TOKEN_OWNER` of the length given, and the caller vouches for the SID copied to `sid`.
    unsafe {
        SetTokenInformation(
            *token,
            TokenOwner,
            std::ptr::from_ref(&owner).cast(),
            size_of::<TOKEN_OWNER>() as u32,
        )
    }
}

/// The SID of the user this process runs as, as an SDDL string (`S-1-...`).
pub fn current_user_sid() -> io::Result<String> {
    let user = current_user()?;
    let mut raw = PWSTR::null();
    // SAFETY: `user` is a valid SID that outlives the call; `raw` receives a string to free with `LocalFree`.
    unsafe { ConvertSidToStringSidW(PSID(user.as_ptr().cast_mut().cast()), &mut raw) }
        .map_err(|e| io::Error::other(format!("ConvertSidToStringSidW failed: {e}")))?;
    // SAFETY: `raw` is a NUL-terminated wide string, live until it is freed below.
    let sid = unsafe { raw.to_string() };
    // Freed before the conversion's error is returned, or that path would leak it.
    // SAFETY: `raw` was allocated for the caller to free, and nothing points into it any more.
    unsafe { LocalFree(Some(HLOCAL(raw.0.cast()))) };
    sid.map_err(|e| io::Error::other(format!("SID was not valid UTF-16: {e}")))
}

#[cfg(test)]
#[path = "account_tests.rs"]
mod account_tests;
