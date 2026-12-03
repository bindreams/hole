//! A registry key of the test's own under HKCU, standing in for a key the test cannot write (HKLM, another user's
//! hive), removed when dropped.

use std::sync::atomic::{AtomicU32, Ordering};

use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
use windows::Win32::System::Registry::{RegSetKeySecurity, HKEY};
use windows_registry::{Key, CURRENT_USER};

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

impl Drop for ScratchKey {
    fn drop(&mut self) {
        // A test that denied itself access gets it back to delete the key.
        if CURRENT_USER.options().access(WRITE_DAC).open(&self.path).is_ok() {
            self.set_dacl("D:(A;;KA;;;WD)");
        }
        let _ = CURRENT_USER.remove_tree(&self.path);
    }
}
