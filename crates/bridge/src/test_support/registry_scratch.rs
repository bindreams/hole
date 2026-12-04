//! A registry key of the test's own under HKCU, standing in for a key the test cannot write (HKLM, another user's
//! hive), removed when dropped.

use std::sync::atomic::{AtomicU32, Ordering};

use windows::core::{HSTRING, PCWSTR};
use windows::Wdk::System::Registry::NtDeleteKey;
use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
use windows::Win32::Storage::FileSystem::DELETE;
use windows::Win32::System::Registry::{
    RegCreateKeyExW, RegOpenKeyExW, RegSetKeySecurity, HKEY, HKEY_CURRENT_USER, KEY_CREATE_LINK, KEY_QUERY_VALUE,
    KEY_SET_VALUE, REG_LINK, REG_OPTION_CREATE_LINK, REG_OPTION_OPEN_LINK, REG_SAM_FLAGS,
};
use windows_registry::{Key, Type, CURRENT_USER};

/// `WRITE_DAC`, the right to replace a key's DACL.
const WRITE_DAC: u32 = 0x0004_0000;

pub(crate) struct ScratchKey {
    path: String,
}

impl ScratchKey {
    /// A name nothing else uses, under `Software\hole-tests\<area>`; the key itself does not exist yet.
    pub(crate) fn named(area: &str, test: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        Self {
            path: format!(r"Software\hole-tests\{area}\{}-{n}-{test}", std::process::id()),
        }
    }

    pub(crate) fn created(area: &str, test: &str) -> (Self, Key) {
        let scratch = Self::named(area, test);
        let key = CURRENT_USER.create(&scratch.path).expect("create the scratch key");
        (scratch, key)
    }

    /// The existing key at `path` below this one, for a DACL of its own. Drop it before this one.
    pub(crate) fn child(&self, path: &str) -> Self {
        Self {
            path: format!(r"{}\{path}", self.path),
        }
    }

    /// A registry link at `path` below this key, whose parent exists, to the key `target`. Drop it before this one.
    pub(crate) fn link(&self, path: &str, target: &ScratchKey) -> ScratchLink {
        let link = ScratchLink {
            path: format!(r"{}\{path}", self.path),
        };
        let sid = crate::target::current_user_sid().expect("this account's SID");
        let mut key = HKEY::default();
        // SAFETY: the path is NUL-terminated, and it and `key` outlive the call.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                &HSTRING::from(&link.path),
                None,
                PCWSTR::null(),
                REG_OPTION_CREATE_LINK,
                KEY_CREATE_LINK | KEY_SET_VALUE,
                None,
                &mut key,
                None,
            )
        };
        assert!(status.is_ok(), "create the link: {status:?}");
        // SAFETY: the handle was opened above and nothing else owns it.
        let key = unsafe { Key::from_raw(key.0) };
        let target: Vec<u8> = format!(r"\REGISTRY\USER\{sid}\{}", target.path)
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        key.set_bytes("SymbolicLinkValue", Type::Other(REG_LINK.0), &target)
            .expect("set the link's target");
        link
    }

    /// The key's path under HKCU.
    pub(crate) fn path(&self) -> &str {
        &self.path
    }

    pub(crate) fn exists(&self) -> bool {
        CURRENT_USER.open(&self.path).is_ok()
    }

    /// Replaces the key's DACL with the one `sddl` spells.
    pub(crate) fn set_dacl(&self, sddl: &str) {
        let key = CURRENT_USER
            .options()
            .access(WRITE_DAC)
            .open(&self.path)
            .expect("open for WRITE_DAC");
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `wide` is NUL-terminated and outlives the call; the
        // descriptor it allocates is freed below.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                windows::core::PCWSTR(wide.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        }
        .expect("parse the SDDL");
        // SAFETY: `key` owns a live handle opened with WRITE_DAC and
        // `descriptor` is the self-relative descriptor parsed above.
        let status = unsafe { RegSetKeySecurity(HKEY(key.as_raw()), DACL_SECURITY_INFORMATION, descriptor) };
        // SAFETY: allocated by the conversion, which asks for `LocalFree`.
        let _ = unsafe { LocalFree(Some(HLOCAL(descriptor.0))) };
        assert_eq!(status.0, 0, "RegSetKeySecurity");
    }
}

/// A registry link, deleted when dropped. The calls that delete a key follow it.
pub(crate) struct ScratchLink {
    path: String,
}

impl ScratchLink {
    pub(crate) fn exists(&self) -> bool {
        self.open(KEY_QUERY_VALUE)
            .is_some_and(|key| key.get_type("SymbolicLinkValue").is_ok())
    }

    /// The link itself, opened with `access`, if it is there.
    fn open(&self, access: REG_SAM_FLAGS) -> Option<Key> {
        let mut key = HKEY::default();
        // SAFETY: the path is NUL-terminated, and it and `key` outlive the call.
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                &HSTRING::from(&self.path),
                Some(REG_OPTION_OPEN_LINK.0),
                access,
                &mut key,
            )
        };
        // SAFETY: the handle was opened above and nothing else owns it.
        status.is_ok().then(|| unsafe { Key::from_raw(key.0) })
    }
}

impl Drop for ScratchLink {
    fn drop(&mut self) {
        if let Some(key) = self.open(REG_SAM_FLAGS(DELETE.0)) {
            // SAFETY: `key` owns a live handle opened with DELETE.
            let _ = unsafe { NtDeleteKey(HANDLE(key.as_raw())) };
        }
    }
}

impl Drop for ScratchKey {
    fn drop(&mut self) {
        // A test that denied itself access gets it back to delete the key.
        if CURRENT_USER.options().access(WRITE_DAC).open(&self.path).is_ok() {
            self.set_dacl("D:(A;;KA;;;WD)");
        }
        let _ = CURRENT_USER.remove_tree(&self.path);
    }
}
