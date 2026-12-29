//! OS group management for IPC access control.
//!
//! Creates and manages a local "hole" group that gates access to the bridge's
//! IPC socket/pipe. Members of this group (plus root/Administrators) can
//! communicate with the bridge.

use std::io;

pub const GROUP_NAME: &str = "hole";

/// Create the `hole` group. Idempotent — succeeds if the group already exists.
pub fn create_group() -> io::Result<()> {
    os::create_group()
}

/// Delete the `hole` group. Idempotent — succeeds if the group doesn't exist.
pub fn delete_group() -> io::Result<()> {
    os::delete_group()
}

/// Add a user to the `hole` group.
pub fn add_user_to_group(username: &str) -> io::Result<()> {
    os::add_user_to_group(username)
}

/// Returns `true` if a local group with the given name exists.
///
/// Used internally by `create_group` and `delete_group` for EAFP-style
/// idempotency. `pub(crate)` for the test module. A lookup that fails is
/// `false`, as a group that is not there.
#[cfg(target_os = "macos")]
pub(crate) fn group_exists(name: &str) -> bool {
    matches!(group_gid(name), Ok(Some(_)))
}

/// The gid of the group `name` in the Mac's own directory node; `None` when there is no such group.
///
/// `dseditgroup` makes a group in that node when it is given no other. `getgrnam(3)` would ask every directory the Mac
/// is bound to, and wait for one on the network that does not answer.
#[cfg(target_os = "macos")]
pub(crate) fn group_gid(name: &str) -> io::Result<Option<u32>> {
    let output = util::system_tool::SystemTool::Dscl
        .command()?
        .args([".", "-read", &format!("/Groups/{name}"), "PrimaryGroupID"])
        .output()?;
    gid_answer(
        output.status.code(),
        &String::from_utf8_lossy(&output.stdout),
        &String::from_utf8_lossy(&output.stderr),
    )
}

/// What `dscl . -read /Groups/<name> PrimaryGroupID` said. The exit code tells a group that is not there from a read that
/// failed; the text of stderr is localized and only quoted.
#[cfg(any(target_os = "macos", test))]
fn gid_answer(exit_code: Option<i32>, stdout: &str, stderr: &str) -> io::Result<Option<u32>> {
    /// The low byte of 14136, the number of `eDSRecordNotFound`.
    const RECORD_NOT_FOUND: i32 = 56;
    match exit_code {
        Some(0) => {
            let gid = stdout.trim().strip_prefix("PrimaryGroupID:");
            let gid = gid.and_then(|gid| gid.trim().parse().ok());
            gid.map(Some)
                .ok_or_else(|| io::Error::other(format!("dscl gave no group id: {:?}", stdout.trim())))
        }
        Some(RECORD_NOT_FOUND) => Ok(None),
        Some(_) | None => Err(io::Error::other(format!(
            "dscl could not read the group (exit code {exit_code:?}): {}",
            stderr.trim()
        ))),
    }
}

/// Detect the real interactive user behind an elevated session.
///
/// On macOS: reads `SUDO_USER`, then `stat -f %Su /dev/console`, then `logname`.
/// On Windows: queries the physical console session via WTS APIs.
///
/// Returns `Err` if the user cannot be determined (e.g. headless install).
pub(crate) fn installing_username() -> io::Result<String> {
    os::installing_username()
}

/// The real interactive user's identity, resolved from the passwd database.
///
/// Built from [`installing_username`] plus a `getpwnam_r(3)` lookup. Used by
/// elevated non-`--service` bridge processes to write user-owned files.
#[cfg(target_os = "macos")]
pub struct RealUser {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: std::path::PathBuf,
}

/// Resolve the real interactive user's uid/gid/home from the passwd database.
///
/// macOS-gated: the sole caller is macOS-only, and the `getpwnam_r` impl lives
/// in the macOS `os` module.
#[cfg(target_os = "macos")]
pub fn resolve_real_user() -> io::Result<RealUser> {
    os::resolve_real_user()
}

/// Look up the SID of any account (user or group) as a string (e.g. `S-1-5-21-...`). `None` when there is no such
/// account; an error when the lookup could not be made.
#[cfg(target_os = "windows")]
pub(crate) fn lookup_sid(name: &str) -> io::Result<Option<String>> {
    os::lookup_sid(name)
}

/// The SID of the `hole` group as a string (e.g. `S-1-5-21-...`). `None` when there is no such group; an error when
/// the lookup could not be made.
#[cfg(target_os = "windows")]
pub(crate) fn group_sid() -> io::Result<Option<String>> {
    lookup_sid(GROUP_NAME)
}

/// The SID of every member of the `hole` group, as the account database holds them now: users, groups and well-known
/// SIDs alike, unresolved. A running process's token is not consulted, so a member added a moment ago is listed.
#[cfg(target_os = "windows")]
pub(crate) fn member_sids() -> io::Result<Vec<String>> {
    os::member_sids(GROUP_NAME)
}

/// The SID of every member of the machine's `Administrators` group, by whatever name Windows' language gives it.
#[cfg(target_os = "windows")]
pub(crate) fn administrators() -> io::Result<Vec<String>> {
    let group = account_name("S-1-5-32-544")?;
    // `BUILTIN\Administrators`: the members are asked for by the name alone.
    os::member_sids(group.rsplit('\\').next().unwrap_or(&group))
}

/// The account `sid` as Windows shows it (`DOMAIN\name`), or `sid` itself for one that is no longer there.
#[cfg(target_os = "windows")]
pub(crate) fn account_name(sid: &str) -> io::Result<String> {
    os::account_name(sid)
}

#[cfg(target_os = "windows")]
pub(crate) use os::sid_to_string;

// macOS implementation ================================================================================================

#[cfg(target_os = "macos")]
mod os {
    use std::io;
    use util::system_tool::SystemTool;

    use super::{group_exists, RealUser, GROUP_NAME};

    pub fn create_group() -> io::Result<()> {
        // EAFP: just try to create. On macOS `dseditgroup -o create` is
        // non-idempotent — when the record already exists it tries to prompt
        // ("Operation cancelled because record could not be replaced", or
        // "Create called on existing record - do you want to overwrite, y or
        // n :", depending on whether stdin is a tty) and exits non-zero. We
        // can't tell that case apart from a real failure by parsing stderr
        // (the messages are localized). Instead, on failure we ask `group_exists`
        // whether the group exists; if it does, our caller's intent is met
        // and we return success — broadening the success condition from
        // "create succeeded" to "the group exists at end of attempt", which
        // is what idempotency requires.
        let output = SystemTool::Dseditgroup
            .command()?
            .args(["-o", "create", GROUP_NAME])
            .output()?;

        if output.status.success() || group_exists(GROUP_NAME) {
            return Ok(());
        }

        Err(io::Error::other(format!(
            "dseditgroup create failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }

    pub fn delete_group() -> io::Result<()> {
        // EAFP, mirror of `create_group`: macOS `dseditgroup -o delete` on a
        // missing group exits non-zero with a localized "not found" stderr.
        // Use `group_exists` to verify post-failure and avoid stderr-substring
        // matching that breaks under non-English locales.
        let output = SystemTool::Dseditgroup
            .command()?
            .args(["-o", "delete", GROUP_NAME])
            .output()?;

        if output.status.success() || !group_exists(GROUP_NAME) {
            return Ok(());
        }

        Err(io::Error::other(format!(
            "dseditgroup delete failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }

    pub fn add_user_to_group(username: &str) -> io::Result<()> {
        let output = SystemTool::Dseditgroup
            .command()?
            .args(["-o", "edit", "-a", username, "-t", "user", GROUP_NAME])
            .output()?;

        if output.status.success() {
            return Ok(());
        }

        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(io::Error::other(format!(
            "dseditgroup add user failed: {}",
            stderr.trim()
        )))
    }

    pub fn installing_username() -> io::Result<String> {
        // 1. Check SUDO_USER (set by sudo and osascript elevation)
        if let Ok(user) = std::env::var("SUDO_USER") {
            if !user.is_empty() && user != "root" {
                return Ok(user);
            }
        }

        // 2. stat /dev/console to find the GUI login user
        let output = SystemTool::Stat
            .command()?
            .args(["-f", "%Su", "/dev/console"])
            .output()?;
        if output.status.success() {
            let user = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !user.is_empty() && user != "root" {
                return Ok(user);
            }
        }

        // 3. logname as last resort
        let output = SystemTool::Logname.command()?.output()?;
        if output.status.success() {
            let user = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !user.is_empty() && user != "root" {
                return Ok(user);
            }
        }

        Err(io::Error::other("could not determine the installing user"))
    }

    pub fn resolve_real_user() -> io::Result<RealUser> {
        let name = super::installing_username()?;
        let cname = std::ffi::CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "username contains NUL"))?;
        let mut buf = vec![0u8; 1024];
        loop {
            let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
            let mut result: *mut libc::passwd = std::ptr::null_mut();
            // SAFETY: cname is NUL-terminated; pwd/buf/result outlive the call.
            let rc = unsafe {
                libc::getpwnam_r(
                    cname.as_ptr(),
                    &mut pwd,
                    buf.as_mut_ptr() as *mut libc::c_char,
                    buf.len(),
                    &mut result,
                )
            };
            if rc == libc::ERANGE {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if rc != 0 {
                return Err(io::Error::from_raw_os_error(rc));
            }
            if result.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no passwd entry for {name}"),
                ));
            }
            use std::os::unix::ffi::OsStrExt;
            // SAFETY: pw_dir is a valid C string for a non-null result.
            let home_bytes = unsafe { std::ffi::CStr::from_ptr(pwd.pw_dir) }.to_bytes();
            let home = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(home_bytes));
            return Ok(RealUser {
                name,
                uid: pwd.pw_uid,
                gid: pwd.pw_gid,
                home,
            });
        }
    }
}

// Windows implementation ==============================================================================================

#[cfg(target_os = "windows")]
mod os {
    use std::io;
    use util::system_tool::SystemTool;

    use super::GROUP_NAME;

    pub fn create_group() -> io::Result<()> {
        let output = SystemTool::Net
            .command()?
            .args(["localgroup", GROUP_NAME, "/add", "/comment:Hole bridge access"])
            .output()?;

        if output.status.success() {
            return Ok(());
        }

        let stderr = String::from_utf8_lossy(&output.stderr);
        // Error code 1379 = "The specified local group already exists."
        if stderr.contains("1379") || stderr.contains("already exists") {
            return Ok(());
        }

        Err(io::Error::other(format!(
            "net localgroup add failed: {}",
            stderr.trim()
        )))
    }

    pub fn delete_group() -> io::Result<()> {
        let output = SystemTool::Net
            .command()?
            .args(["localgroup", GROUP_NAME, "/delete"])
            .output()?;

        if output.status.success() {
            return Ok(());
        }

        let stderr = String::from_utf8_lossy(&output.stderr);
        // Error code 1376 = "The specified local group does not exist."
        if stderr.contains("1376") || stderr.contains("does not exist") {
            return Ok(());
        }

        Err(io::Error::other(format!(
            "net localgroup delete failed: {}",
            stderr.trim()
        )))
    }

    pub fn add_user_to_group(username: &str) -> io::Result<()> {
        let output = SystemTool::Net
            .command()?
            .args(["localgroup", GROUP_NAME, username, "/add"])
            .output()?;

        if output.status.success() {
            return Ok(());
        }

        let stderr = String::from_utf8_lossy(&output.stderr);
        // Error code 1378 = "The specified account name is already a member of the group."
        if stderr.contains("1378") || stderr.contains("already a member") {
            return Ok(());
        }

        Err(io::Error::other(format!(
            "net localgroup add user failed: {}",
            stderr.trim()
        )))
    }

    pub fn installing_username() -> io::Result<String> {
        use windows::core::PWSTR;
        use windows::Win32::System::RemoteDesktop::{
            WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQuerySessionInformationW, WTSUserName,
        };

        // SAFETY: WTSGetActiveConsoleSessionId has no preconditions. Returns
        // 0xFFFFFFFF if no session is attached, which we check below.
        let session_id = unsafe { WTSGetActiveConsoleSessionId() };
        if session_id == 0xFFFFFFFF {
            return Err(io::Error::other(
                "no physical console session found (headless/RDP install)",
            ));
        }

        let mut buffer = PWSTR::null();
        let mut bytes_returned: u32 = 0;

        // SAFETY: `session_id` is a valid session (checked != 0xFFFFFFFF above).
        // `buffer` and `bytes_returned` are out-parameters; Windows allocates the
        // buffer via WTSFreeMemory-compatible allocator. We free it below.
        unsafe {
            WTSQuerySessionInformationW(
                None, // local server
                session_id,
                WTSUserName,
                &mut buffer as *mut PWSTR as *mut _,
                &mut bytes_returned,
            )
        }
        .map_err(|e| io::Error::other(format!("WTSQuerySessionInformationW failed: {e}")))?;

        // SAFETY: The successful WTSQuerySessionInformationW call guarantees
        // `buffer.0` points to a valid UTF-16 string of `bytes_returned` bytes.
        // Windows always returns an even byte count for UTF-16 data (including the
        // null terminator). We convert to `len` u16 code units via from_raw_parts.
        let username = unsafe {
            debug_assert_eq!(bytes_returned % 2, 0, "WTS returned odd byte count");
            let len = (bytes_returned as usize) / 2;
            let slice = std::slice::from_raw_parts(buffer.0, len);
            // Trim trailing null
            let end = slice.iter().position(|&c| c == 0).unwrap_or(len);
            String::from_utf16_lossy(&slice[..end])
        };

        // SAFETY: `buffer.0` was allocated by WTSQuerySessionInformationW and must
        // be freed with WTSFreeMemory. We have finished reading the data above.
        unsafe {
            WTSFreeMemory(buffer.0 as *mut _);
        }

        if username.is_empty() {
            return Err(io::Error::other("console session has no user"));
        }

        Ok(username)
    }

    /// Look up any account name (user or group) and return its SID as a string. `ERROR_NONE_MAPPED` is the answer
    /// "no such account" and is `None`; any other failure is an error.
    pub fn lookup_sid(name: &str) -> io::Result<Option<String>> {
        use windows::core::PWSTR;
        use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NONE_MAPPED};
        use windows::Win32::Security::{LookupAccountNameW, SID_NAME_USE};

        let account_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();

        // First call: get required buffer sizes
        let mut sid_size: u32 = 0;
        let mut domain_size: u32 = 0;
        let mut sid_type = SID_NAME_USE::default();

        // SAFETY: First call to get required buffer sizes. `account_name` is a valid
        // null-terminated UTF-16 string kept alive for the call. Output buffer
        // pointers are None (size query only). `sid_size` and `domain_size` are
        // out-parameters filled with required sizes. Expected to fail with
        // ERROR_INSUFFICIENT_BUFFER.
        let first = unsafe {
            LookupAccountNameW(
                None,
                windows::core::PCWSTR(account_name.as_ptr()),
                None,
                &mut sid_size,
                None,
                &mut domain_size,
                &mut sid_type,
            )
        };
        match first {
            Ok(()) => {}
            Err(e) if e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() => {}
            Err(e) if e.code() == ERROR_NONE_MAPPED.to_hresult() => return Ok(None),
            Err(e) => return Err(io::Error::other(format!("LookupAccountNameW failed for '{name}': {e}"))),
        }

        // Second call: fill buffers
        // The global allocator guarantees alignment >= align_of::<usize>() (8 on
        // 64-bit, 4 on 32-bit), which satisfies PSID's DWORD alignment requirement.
        let mut sid_buf = vec![0u8; sid_size as usize];
        debug_assert_eq!(
            sid_buf.as_ptr() as usize % std::mem::align_of::<u32>(),
            0,
            "SID buffer must be DWORD-aligned"
        );
        let mut domain_buf = vec![0u16; domain_size as usize];
        let sid_ptr = windows::Win32::Security::PSID(sid_buf.as_mut_ptr() as *mut _);

        // SAFETY: Second call with correctly sized buffers. `sid_buf` is at least
        // `sid_size` bytes (allocated above). `domain_buf` is at least `domain_size`
        // u16 elements. `account_name` remains alive. `sid_ptr` wraps `sid_buf`'s
        // pointer. The result is checked with `?`.
        unsafe {
            LookupAccountNameW(
                None,
                windows::core::PCWSTR(account_name.as_ptr()),
                Some(sid_ptr),
                &mut sid_size,
                Some(PWSTR(domain_buf.as_mut_ptr())),
                &mut domain_size,
                &mut sid_type,
            )
        }
        .map_err(|e| io::Error::other(format!("LookupAccountNameW failed: {e}")))?;

        // SAFETY: `sid_ptr` contains a valid SID written by the successful
        // LookupAccountNameW call, and `sid_buf` outlives this call.
        unsafe { sid_to_string(sid_ptr) }.map(Some)
    }

    /// The members of the local group `group`, each as a SID string, read at level 0: the SID alone. A member whose
    /// account no longer resolves to a name (a deleted domain account) is listed all the same; resolving each SID to
    /// a name would fail on it. A deleted local account is no longer a member: Windows takes it out of its groups.
    /// Every page is read; there is no cap.
    pub fn member_sids(group: &str) -> io::Result<Vec<String>> {
        use windows::core::{HSTRING, PCWSTR};
        use windows::Win32::Foundation::ERROR_MORE_DATA;
        use windows::Win32::NetworkManagement::NetManagement::{
            NERR_Success, NetApiBufferFree, NetLocalGroupGetMembers, LOCALGROUP_MEMBERS_INFO_0, MAX_PREFERRED_LENGTH,
        };

        let group_wide = HSTRING::from(group);
        let mut sids = Vec::new();
        // Zero on the first call; the API advances it and it is passed back unchanged.
        let mut resume: usize = 0;
        loop {
            let mut buffer: *mut u8 = std::ptr::null_mut();
            let mut read: u32 = 0;
            let mut total: u32 = 0;
            // SAFETY: `group_wide` is a valid null-terminated string kept alive for the call; the server name is
            // null (this machine). The out-parameters are stack locals. On success and on ERROR_MORE_DATA the API
            // allocates `buffer`, which is freed below with NetApiBufferFree on every path.
            let status = unsafe {
                NetLocalGroupGetMembers(
                    PCWSTR::null(),
                    &group_wide,
                    0,
                    &mut buffer,
                    MAX_PREFERRED_LENGTH,
                    &mut read,
                    &mut total,
                    Some(&mut resume),
                )
            };
            let page = if buffer.is_null() {
                Ok(())
            } else {
                // SAFETY: a non-null `buffer` holds `read` LOCALGROUP_MEMBERS_INFO_0 entries, each pointing at a
                // valid SID inside the same allocation, which stays alive until the free below.
                let page = unsafe {
                    std::slice::from_raw_parts(buffer.cast::<LOCALGROUP_MEMBERS_INFO_0>(), read as usize)
                        .iter()
                        .try_for_each(|member| sid_to_string(member.lgrmi0_sid).map(|sid| sids.push(sid)))
                };
                // SAFETY: `buffer` was allocated by NetLocalGroupGetMembers and is freed exactly once.
                unsafe { NetApiBufferFree(Some(buffer.cast())) };
                page
            };
            page?;
            if status == NERR_Success {
                return Ok(sids);
            }
            if status != ERROR_MORE_DATA.0 {
                return Err(io::Error::other(format!(
                    "NetLocalGroupGetMembers failed for '{group}': error {status}"
                )));
            }
        }
    }

    pub fn account_name(sid: &str) -> io::Result<String> {
        use windows::core::{HSTRING, PCWSTR, PWSTR};
        use windows::Win32::Foundation::{LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_NONE_MAPPED, HLOCAL};
        use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
        use windows::Win32::Security::{LookupAccountSidW, PSID, SID_NAME_USE};

        let mut binary = PSID::default();
        // SAFETY: the text outlives the call; `binary` receives an allocation freed below.
        unsafe { ConvertStringSidToSidW(&HSTRING::from(sid), &mut binary) }?;
        let look_up = |name: &mut [u16], domain: &mut [u16]| {
            let (mut name_len, mut domain_len) = (name.len() as u32, domain.len() as u32);
            let mut kind = SID_NAME_USE::default();
            // SAFETY: `binary` is a valid SID and each buffer is writable for the length passed with it.
            let found = unsafe {
                LookupAccountSidW(
                    PCWSTR::null(),
                    binary,
                    (!name.is_empty()).then_some(PWSTR(name.as_mut_ptr())),
                    &mut name_len,
                    (!domain.is_empty()).then_some(PWSTR(domain.as_mut_ptr())),
                    &mut domain_len,
                    &mut kind,
                )
            };
            (found, name_len as usize, domain_len as usize)
        };
        let (mut name, mut domain) = (Vec::new(), Vec::new());
        let shown = loop {
            match look_up(&mut name, &mut domain) {
                (Ok(()), name_len, domain_len) => {
                    let name = String::from_utf16_lossy(&name[..name_len]);
                    let domain = String::from_utf16_lossy(&domain[..domain_len]);
                    break Ok(match domain.is_empty() {
                        true => name,
                        false => format!("{domain}\\{name}"),
                    });
                }
                (Err(e), name_len, domain_len) if e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() => {
                    name.resize(name_len, 0);
                    domain.resize(domain_len, 0);
                }
                (Err(e), ..) if e.code() == ERROR_NONE_MAPPED.to_hresult() => break Ok(sid.to_owned()),
                (Err(e), ..) => break Err(e.into()),
            }
        };
        // SAFETY: `binary` was allocated by the conversion for the caller to free, and nothing uses it any more.
        unsafe { LocalFree(Some(HLOCAL(binary.0))) };
        shown
    }

    /// `sid` as a string (`S-1-...`).
    ///
    /// # Safety
    ///
    /// `sid` points at a valid SID that stays alive for the call.
    pub(crate) unsafe fn sid_to_string(sid: windows::Win32::Security::PSID) -> io::Result<String> {
        use windows::core::PWSTR;
        use windows::Win32::Security::Authorization::ConvertSidToStringSidW;

        // SAFETY: the caller vouches for `sid`. `string_sid` is an out-parameter that Windows
        // allocates via LocalAlloc; we free it with LocalFree below.
        let mut string_sid = PWSTR::null();
        unsafe { ConvertSidToStringSidW(sid, &mut string_sid) }
            .map_err(|e| io::Error::other(format!("ConvertSidToStringSidW failed: {e}")))?;

        // SAFETY: `string_sid.0` is a valid null-terminated UTF-16 string allocated
        // by ConvertSidToStringSidW. The pointer walk terminates at the null
        // terminator. from_raw_parts reads exactly `len` elements.
        let sid_string = unsafe {
            let len = (0..).take_while(|&i| *string_sid.0.add(i) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(string_sid.0, len))
        };

        // SAFETY: `string_sid.0` was allocated by ConvertSidToStringSidW via
        // LocalAlloc. Freed exactly once here after we have finished reading it.
        unsafe {
            windows::Win32::Foundation::LocalFree(Some(windows::Win32::Foundation::HLOCAL(string_sid.0 as *mut _)));
        }

        Ok(sid_string)
    }
}

#[cfg(test)]
#[path = "group_tests.rs"]
mod group_tests;
