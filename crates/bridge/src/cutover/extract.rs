//! Extract the bare binaries from the verified update archive onto the
//! destination volume, in-process (no external unpacker). The privileged bridge
//! (SYSTEM/root) cannot trust the non-admin GUI
//! that hands it the payload over the IPC socket: it re-verifies the payload
//! offline against the embedded minisign key before any irreversible step
//! (fail-closed). A deeper Authenticode/codesign observation belongs here as
//! log-only defense-in-depth (NOT a gate — gating risks a self-inflicted brick
//! on signing-cert rotation).
//!
//! Same-volume staging is required so the subsequent rename is a directory-entry
//! flip, not a cross-volume copy (Windows) / `EXDEV` (macOS).

use std::io;
use std::path::{Path, PathBuf};

/// Directory name of the private payload copy (see [`private_payload_dir`]).
const PAYLOAD_NAME: &str = ".update-payload";

/// File name of the private payload copy. The Windows uninstall deletes it by this name.
const PAYLOAD_FILE: &str = "archive";

/// Per-OS base for the bridge-private payload copy that closes the verify/extract
/// TOCTOU. The IPC re-verifies and extracts ONLY this copy, never the caller-
/// supplied path: a hole-group member can pass a genuinely-signed payload, then
/// overwrite it before extract opens it. Copying first to a directory the
/// attacker cannot write makes the verified bytes the extracted bytes.
///
/// Windows: the install dir (`current_exe` parent), the same root-trust anchor
/// `extract` already relies on. The MSI's is in Program Files, writable only by
/// admin/SYSTEM; an install made by 0.7.1 or earlier can be in another folder.
/// macOS: the root-owned service `state_dir`.
pub fn private_payload_dir(state_dir: &Path) -> io::Result<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let _ = state_dir;
        let install_dir = std::env::current_exe()?
            .parent()
            .ok_or_else(|| io::Error::other("current_exe has no parent dir"))?
            .to_path_buf();
        Ok(install_dir.join(PAYLOAD_NAME))
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok(state_dir.join(PAYLOAD_NAME))
    }
}

/// Copy the caller-supplied payload into `private_dir` (created owner-only on
/// unix) and return the copy path. The copy is the only payload the bridge then
/// verifies and extracts, so a post-copy mutation of the source is inert. A
/// leftover copy from a crashed prior attempt is cleared first.
pub fn stage_payload(payload_path: &Path, private_dir: &Path) -> io::Result<PathBuf> {
    if private_dir.exists() {
        std::fs::remove_dir_all(private_dir)?;
    }
    std::fs::create_dir_all(private_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(private_dir, std::fs::Permissions::from_mode(0o700))?;
    }

    let copy = private_dir.join(PAYLOAD_FILE);
    std::fs::copy(payload_path, &copy)?;
    Ok(copy)
}

/// Re-verify the payload offline before the irreversible steps: minisign over
/// the caller-supplied `SHA256SUMS` manifest, then the payload's SHA-256 against
/// its manifest entry. The GUI already verified on download, but it is the
/// attacker in the bridge's trust model — re-verification here is mandatory and
/// fully offline (the manifest + signature are passed in, no network).
pub fn reverify(
    payload_path: &Path,
    asset_name: &str,
    sha256sums: &str,
    sha256sums_minisig: &str,
) -> Result<(), hole_common::verify::VerifyError> {
    hole_common::verify::verify_payload_offline(payload_path, asset_name, sha256sums, sha256sums_minisig)
}

/// Staged binaries extracted onto the destination volume, ready to rename-swap.
///
/// Windows carries only the staging dir: the detached cutover child re-finds
/// every bundled binary by name under it, so individual staged paths aren't
/// threaded here.
#[derive(Debug)]
pub struct ExtractedImages {
    /// Directory on the destination volume holding the extracted binaries.
    pub staging_dir: PathBuf,
    /// The staged `Hole.app` bundle.
    #[cfg(target_os = "macos")]
    pub app: PathBuf,
    /// The staged helper Mach-O, beside the installed one.
    #[cfg(target_os = "macos")]
    pub helper: StagedHelper,
}

/// Extract the bare binaries onto the destination volume.
///
/// Windows: unzip the verified `.zip` payload into a staging dir on the same
/// volume as the install dir (the cutover re-finds each bundled binary under
/// it). macOS: untar-gz the verified payload's `Hole.app` onto the destination
/// volume, then stage the helper. A folder of the helper's that someone other than root can change is an
/// [`UnsafeFolders`](crate::unsafe_folders::UnsafeFolders) error, with nothing written in it.
pub fn extract(payload_path: &Path, staging_parent: &Path) -> std::io::Result<ExtractedImages> {
    #[cfg(target_os = "windows")]
    {
        imp_windows::extract(payload_path, staging_parent)
    }
    #[cfg(target_os = "macos")]
    {
        imp_macos::extract(payload_path, staging_parent)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = (payload_path, staging_parent);
        Err(std::io::Error::other("update extraction unsupported on this platform"))
    }
}

#[cfg(target_os = "macos")]
pub use imp_macos::{discard_staged_helper, HelperStage, StagedHelper};

#[cfg(all(test, target_os = "macos"))]
pub(crate) use imp_macos::extract_to;

#[cfg(target_os = "windows")]
pub use imp_windows::{find_staged, find_staged_exe};

#[cfg(all(test, target_os = "windows"))]
pub(crate) use imp_windows::find_file_inner;

#[cfg(all(test, target_os = "windows"))]
pub(crate) use imp_windows::extract_into;

#[cfg(target_os = "windows")]
mod imp_windows {
    use std::path::{Path, PathBuf};

    use super::ExtractedImages;

    /// Subdirectory where the unzipped payload lands.
    const STAGING_NAME: &str = ".update-staging";
    /// The binary used for the post-extract fail-closed presence check.
    pub const EXE_NAME: &str = "hole.exe";

    /// Locate `name` under a staging dir, erroring if absent (the detached
    /// `bridge cutover` child receives only the staging dir path, so it re-finds
    /// each bundled binary by name).
    pub fn find_staged(staging_dir: &Path, name: &str) -> std::io::Result<PathBuf> {
        find_file(staging_dir, name)?
            .ok_or_else(|| std::io::Error::other(format!("{name} not found in staged payload under {staging_dir:?}")))
    }

    /// Locate the staged `hole.exe` — the payload-present fail-closed check.
    pub fn find_staged_exe(staging_dir: &Path) -> std::io::Result<PathBuf> {
        find_staged(staging_dir, EXE_NAME)
    }

    /// Unzip the payload into a staging dir on the SAME volume as the installed
    /// binary (the swap is `std::fs::rename`, which fails cross-device).
    /// `_staging_parent` (the service state dir) is ignored on Windows: it may be
    /// on a different volume than the install dir, the only same-volume parent
    /// that is safe when the install dir is under Program Files.
    pub fn extract(payload_path: &Path, _staging_parent: &Path) -> std::io::Result<ExtractedImages> {
        let install_dir = std::env::current_exe()?
            .parent()
            .ok_or_else(|| std::io::Error::other("current_exe has no parent dir"))?
            .to_path_buf();
        extract_into(&install_dir, payload_path)
    }

    /// Unpack the payload into `install_dir/.update-staging`. `install_dir` is a
    /// parameter (not re-derived from `current_exe`) so the staging-cleanup +
    /// fail-closed wiring is testable.
    pub(crate) fn extract_into(install_dir: &Path, payload_path: &Path) -> std::io::Result<ExtractedImages> {
        let staging_dir = install_dir.join(STAGING_NAME);
        // A leftover staging dir from a crashed prior attempt would poison the
        // unpack; start clean.
        if staging_dir.exists() {
            std::fs::remove_dir_all(&staging_dir)?;
        }
        std::fs::create_dir_all(&staging_dir)?;

        payload_archive::unpack_zip(payload_path, &staging_dir)?;

        // Fail-closed: confirm hole.exe is present before the irreversible swap.
        find_staged_exe(&staging_dir)?;
        Ok(ExtractedImages { staging_dir })
    }

    /// Find `name` anywhere under `root`. The payload zip is flat, so a top-level
    /// scan would suffice; the recursive walk is defense-in-depth against a
    /// non-flat archive layout. Guards against directory symlink cycles:
    /// `is_dir()` follows symlinks, so a cycle would otherwise recurse forever —
    /// a `visited` set of canonical paths breaks it. This is a cycle BREAK, not a
    /// depth cap (the tree is otherwise traversed in full).
    fn find_file(root: &Path, name: &str) -> std::io::Result<Option<PathBuf>> {
        let mut visited = std::collections::HashSet::new();
        find_file_inner(root, name, &mut visited)
    }

    pub(crate) fn find_file_inner(
        dir: &Path,
        name: &str,
        visited: &mut std::collections::HashSet<PathBuf>,
    ) -> std::io::Result<Option<PathBuf>> {
        // Dedup on the resolved identity so a symlink back to an ancestor is a
        // no-op the second time. If canonicalize fails (broken reparse point,
        // path too long), fall back to the literal path as the key: this dedups
        // only byte-identical literal paths (not symlink aliases), but that beats
        // hiding a real target under an unresolvable dir by skipping it.
        let key = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        if !visited.insert(key) {
            return Ok(None);
        }
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.is_dir() {
                if let Some(found) = find_file_inner(&path, name, visited)? {
                    return Ok(Some(found));
                }
            } else if path.file_name().is_some_and(|f| f == name) {
                return Ok(Some(path));
            }
        }
        Ok(None)
    }
}

#[cfg(target_os = "macos")]
mod imp_macos {
    //! Unpack the verified `.tar.gz` payload in-process, select its single
    //! `Hole.app`, and stage the helper Mach-O beside the installed helper.
    //!
    //! Same-volume assumption: `/Applications`, `/Library`, and `/var` (the
    //! staging parent) are firmlinks into the one shared APFS Data volume on a
    //! standard install, so staging here is same-volume with both swap
    //! destinations. A non-standard layout that breaks this is caught — not
    //! assumed away: `swap_one`'s `same_volume` check fails closed (EXDEV) before
    //! any irreversible step.

    use std::path::{Path, PathBuf};

    use super::ExtractedImages;
    use crate::dir_ops::{read_vouched_file, remove_owned_file, OwnedFile};
    use crate::platform::os::STAGED_HELPER_PATH;

    /// Subdirectory on the destination volume where the bundle is staged.
    const STAGING_NAME: &str = ".update-staging";
    /// Helper Mach-O inside the `.app` (what the privileged helper runs).
    const HELPER_IN_APP: &str = "Contents/MacOS/hole";

    pub fn extract(payload_path: &Path, staging_parent: &Path) -> std::io::Result<ExtractedImages> {
        extract_to(payload_path, staging_parent, HelperStage::system())
    }

    /// Where an update stages the next helper, and whose it is.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct HelperStage {
        pub path: PathBuf,
        pub owner: (u32, u32),
    }

    impl HelperStage {
        /// The service's: [`STAGED_HELPER_PATH`], root's.
        pub fn system() -> HelperStage {
            HelperStage {
                path: PathBuf::from(STAGED_HELPER_PATH),
                owner: (0, 0),
            }
        }
    }

    /// The helper an update staged. Dropped, it is removed, unless [`Self::swapped_in`] says the swap took it: a
    /// cutover that fails, never starts or is cut short leaves no helper behind.
    #[derive(Debug)]
    pub struct StagedHelper {
        /// `None` once the swap took it.
        stage: Option<HelperStage>,
    }

    impl StagedHelper {
        /// Takes charge of the helper staged at `stage`.
        pub fn new(stage: HelperStage) -> StagedHelper {
            StagedHelper { stage: Some(stage) }
        }

        pub fn path(&self) -> &Path {
            &self.stage.as_ref().expect("held until dropped or swapped in").path
        }

        /// The swap moved it onto the installed helper: nothing at its name is its to remove.
        pub fn swapped_in(mut self) {
            self.stage = None;
        }
    }

    impl Drop for StagedHelper {
        fn drop(&mut self) {
            if let Some(stage) = &self.stage {
                discard_staged_helper(stage);
            }
        }
    }

    /// Removes the helper staged at `stage` and what a write of it cut short left. A failure is logged and no more:
    /// the next update's `extract` replaces what is left, and an uninstall removes it.
    pub fn discard_staged_helper(stage: &HelperStage) {
        if let Err(e) = remove_owned_file(&stage.path) {
            tracing::warn!(
                error = &e as &dyn std::error::Error,
                "could not remove the helper an update staged"
            );
        }
    }

    /// [`extract`], staging the helper at `stage`.
    pub(crate) fn extract_to(
        payload_path: &Path,
        staging_parent: &Path,
        stage: HelperStage,
    ) -> std::io::Result<ExtractedImages> {
        let staging_dir = staging_parent.join(STAGING_NAME);
        if staging_dir.exists() {
            std::fs::remove_dir_all(&staging_dir)?;
        }
        std::fs::create_dir_all(&staging_dir)?;

        payload_archive::unpack_targz(payload_path, &staging_dir)?;
        let app = payload_archive::find_single_app(&staging_dir)?;

        // Outside the `.app`: its swap deletes the staged tree. Written as a fresh `owner`-owned 0755 file, so only the
        // binary's bytes reach what root runs.
        let binary = read_vouched_file(&app.join(HELPER_IN_APP))?;
        let [helper] = OwnedFile::open([&stage.path], &[], stage.owner)?;
        helper.write(&binary, 0o755)?;
        Ok(ExtractedImages {
            staging_dir,
            app,
            helper: StagedHelper::new(stage),
        })
    }
}

#[cfg(test)]
#[path = "extract_tests.rs"]
mod extract_tests;
