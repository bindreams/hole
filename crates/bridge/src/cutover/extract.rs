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

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use hole_common::update_asset::UpdateAsset;

use crate::lifecycle::AdmissionError;

/// Directory name of the private payload copy (see [`StagingFolders::payload`]).
const PAYLOAD_NAME: &str = ".update-payload";

/// Directory name of the extracted images (see [`StagingFolders::images`]).
const IMAGES_NAME: &str = ".update-staging";

/// File name of the private payload copy. The Windows uninstall deletes it by this name.
const PAYLOAD_FILE: &str = "archive";

/// The two folders an update stages in. Their names are fixed: the marker lets one update stage at a time.
///
/// The folder they are in is on the volume of the images the cutover swaps, and only the service writes to it.
/// Windows: the install dir (`current_exe` parent). The MSI's is in Program Files, writable only by admin/SYSTEM; an
/// install made by 0.7.1 or earlier can be in another folder. The state dir can be on another volume.
/// macOS: the [`ServiceFolder`].
#[derive(Debug, Clone)]
pub struct StagingFolders {
    payload: PathBuf,
    images: PathBuf,
}

/// The installed service's state folder, the only one an update stages in on macOS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceFolder {
    pub path: PathBuf,
    /// How many of the folders above `path` are checked too.
    pub checked_above: usize,
    pub owner: (u32, u32),
}

impl ServiceFolder {
    /// Root's `/var/db/hole/state`, checked from `/var/db`.
    pub fn system() -> ServiceFolder {
        ServiceFolder {
            path: crate::cutover::service_state_dir(),
            checked_above: 2,
            owner: (0, 0),
        }
    }
}

/// Why a bridge has nowhere to stage an update. Nothing was staged.
#[derive(Debug, thiserror::Error)]
pub enum StagingFoldersError {
    /// Windows: the running executable names no folder.
    #[error("the install folder cannot be found")]
    InstallFolder(#[source] io::Error),
    /// macOS: this bridge runs without `--service`, or it keeps its state elsewhere than the installed service.
    #[error("the bridge with the state folder {} is not the installed service", .0.display())]
    NotTheService(PathBuf),
    /// macOS: someone other than root can change the folder or one above it, or Hole cannot tell.
    #[error("the update's staging folder is not safe to use")]
    Unsafe(#[source] crate::unsafe_folders::UnsafeFolders),
}

impl StagingFolders {
    /// The folders of the bridge whose state dir is `state_dir`.
    ///
    /// macOS: the bridge must be the installed service, whose folder is `service` (`None` for one run without `--service`,
    /// which may hand its state folder to the person who runs it). `state_dir` must be that folder, and only root and
    /// [`ServiceFolder::owner`] may be able to change it or the [`ServiceFolder::checked_above`] folders above it. No
    /// one else can then change a name on the way to what is staged, so a later lookup of its path reaches the folder
    /// that was checked. A folder that is missing is made.
    pub fn new(state_dir: &Path, service: Option<&ServiceFolder>) -> Result<Self, StagingFoldersError> {
        #[cfg(target_os = "windows")]
        {
            let _ = (state_dir, service);
            let exe = std::env::current_exe().map_err(StagingFoldersError::InstallFolder)?;
            let install_dir = exe
                .parent()
                .ok_or_else(|| StagingFoldersError::InstallFolder(io::Error::other("current_exe has no parent dir")))?;
            Ok(Self::in_folder(install_dir))
        }
        #[cfg(target_os = "macos")]
        {
            imp_macos::check_staging_folder(state_dir, service)?;
            Ok(Self::in_folder(state_dir))
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let _ = service;
            Ok(Self::in_folder(state_dir))
        }
    }

    pub(super) fn in_folder(folder: &Path) -> Self {
        Self {
            payload: folder.join(PAYLOAD_NAME),
            images: folder.join(IMAGES_NAME),
        }
    }

    /// The bridge-private copy of the payload, which closes the verify/extract TOCTOU. The IPC re-verifies and extracts
    /// ONLY this copy, never the caller-supplied path: a hole-group member can pass a genuinely-signed payload, then
    /// overwrite it before extract opens it. Copying first to a directory the attacker cannot write makes the verified
    /// bytes the extracted bytes.
    pub fn payload(&self) -> &Path {
        &self.payload
    }

    /// The images extracted from that copy.
    pub fn images(&self) -> &Path {
        &self.images
    }

    /// Removes the copy of the payload. A failure is only logged: the next update clears the folder before it stages.
    pub(crate) fn remove_payload(&self) {
        remove_staged(&self.payload);
    }

    /// Removes the extracted images, as [`Self::remove_payload`] does the copy.
    pub(crate) fn remove_images(&self) {
        remove_staged(&self.images);
    }
}

/// Why no copy of the payload was made.
#[derive(Debug, thiserror::Error)]
pub enum StageError {
    /// The file the caller names cannot be read, or is not a regular file.
    #[error("the update's payload cannot be read")]
    Source(#[source] io::Error),
    /// The bridge could not write its own copy.
    #[error("the update's payload cannot be copied")]
    Copy(#[source] io::Error),
    /// The bridge has been asked to stop.
    #[error(transparent)]
    Refused(#[from] AdmissionError),
}

/// How much of the payload is copied between two looks at whether the update goes on.
const COPY_CHUNK: usize = 1 << 20;

/// Copy the caller-supplied payload into `private_dir` (created owner-only on
/// unix) and return the copy path. The copy is the only payload the bridge then
/// verifies and extracts, so a post-copy mutation of the source is inert. A
/// leftover copy from a crashed prior attempt is cleared first.
///
/// The source is refused unless it is a regular file. Its path is not judged:
/// the payload's trust is its signature, checked on the copy.
///
/// `may_go_on` is asked before each chunk, because the caller chooses the file and so how long the copy takes.
pub fn stage_payload(
    payload_path: &Path,
    private_dir: &Path,
    may_go_on: impl Fn() -> Result<(), AdmissionError>,
) -> Result<PathBuf, StageError> {
    let mut payload = util::dir::open_regular(payload_path).map_err(StageError::Source)?;
    let (path, mut copy) = create_copy(private_dir).map_err(StageError::Copy)?;
    let mut chunk = vec![0; COPY_CHUNK];
    loop {
        may_go_on()?;
        let read = match payload.read(&mut chunk) {
            Ok(0) => return Ok(path),
            Ok(read) => read,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(StageError::Source(e)),
        };
        copy.write_all(&chunk[..read]).map_err(StageError::Copy)?;
    }
}

/// An empty file for the payload's copy, alone in `private_dir`, and its path.
fn create_copy(private_dir: &Path) -> io::Result<(PathBuf, File)> {
    make_empty_folder(private_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(private_dir, std::fs::Permissions::from_mode(0o700))?;
    }

    let path = private_dir.join(PAYLOAD_FILE);
    let copy = std::fs::File::create(&path)?;
    Ok((path, copy))
}

/// A folder an update stages in, new and empty.
fn make_empty_folder(dir: &Path) -> io::Result<()> {
    clear_folder(dir)?;
    std::fs::create_dir_all(dir)
}

/// Removes a folder an update stages in, if it is there.
fn clear_folder(dir: &Path) -> io::Result<()> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn remove_staged(dir: &Path) {
    if let Err(e) = clear_folder(dir) {
        tracing::warn!(
            error = &e as &dyn std::error::Error,
            "failed to remove an update's staging folder"
        );
    }
}

/// Re-verify the payload offline before the irreversible steps: minisign over
/// the caller-supplied `SHA256SUMS` manifest, then the payload's SHA-256 against
/// its manifest entry. The GUI already verified on download, but it is the
/// attacker in the bridge's trust model — re-verification here is mandatory and
/// fully offline (the manifest + signature are passed in, no network).
pub fn reverify(
    payload_path: &Path,
    asset: &UpdateAsset,
    sha256sums: &str,
    sha256sums_minisig: &str,
) -> Result<(), hole_common::verify::VerifyError> {
    hole_common::verify::verify_payload_offline(payload_path, &asset.to_string(), sha256sums, sha256sums_minisig)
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

/// Extract the bare binaries into `staging_dir` ([`StagingFolders::images`]), cleared first: what a crashed prior
/// attempt left would poison the unpack. An error leaves what was unpacked so far, for the caller to remove.
///
/// Windows: unzip the verified `.zip` payload (the cutover re-finds each bundled binary under
/// it). macOS: untar-gz the verified payload's `Hole.app`, then stage the helper. A folder of the helper's that Hole
/// cannot use is an [`UnsafeFolders`](crate::unsafe_folders::UnsafeFolders) error, with nothing written in it.
pub fn extract(payload_path: &Path, staging_dir: &Path) -> std::io::Result<ExtractedImages> {
    #[cfg(target_os = "windows")]
    {
        imp_windows::unpack(payload_path, staging_dir)
    }
    #[cfg(target_os = "macos")]
    {
        imp_macos::extract_to(payload_path, staging_dir, HelperStage::system())
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = (payload_path, staging_dir);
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

#[cfg(target_os = "windows")]
mod imp_windows {
    use std::path::{Path, PathBuf};

    use super::ExtractedImages;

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

    /// Unzip the payload into `staging_dir`.
    pub(super) fn unpack(payload_path: &Path, staging_dir: &Path) -> std::io::Result<ExtractedImages> {
        super::make_empty_folder(staging_dir)?;
        payload_archive::unpack_zip(payload_path, staging_dir)?;
        // Fail-closed: confirm hole.exe is present before the irreversible swap.
        find_staged_exe(staging_dir)?;
        Ok(ExtractedImages {
            staging_dir: staging_dir.to_owned(),
        })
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

    use super::{make_empty_folder, ExtractedImages, ServiceFolder, StagingFoldersError};
    use crate::dir_ops::{open_folders, read_vouched_file, remove_owned_file, OwnedFile};
    use crate::platform::os::STAGED_HELPER_PATH;
    use crate::unsafe_folders::Purpose;

    /// Helper Mach-O inside the `.app` (what the privileged helper runs).
    const HELPER_IN_APP: &str = "Contents/MacOS/hole";

    /// Whether an update may stage in `state_dir`, as [`super::StagingFolders::new`] says.
    pub(super) fn check_staging_folder(
        state_dir: &Path,
        service: Option<&ServiceFolder>,
    ) -> Result<(), StagingFoldersError> {
        let Some(service) = service.filter(|service| service.path == state_dir) else {
            return Err(StagingFoldersError::NotTheService(state_dir.to_path_buf()));
        };
        let mut folders: Vec<&Path> = state_dir.ancestors().take(service.checked_above + 1).collect();
        folders.reverse();
        open_folders(&folders, service.owner, Purpose::UpdateFiles).map_err(StagingFoldersError::Unsafe)?;
        Ok(())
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

    /// [`super::extract`], staging the helper at `stage`.
    pub(crate) fn extract_to(
        payload_path: &Path,
        staging_dir: &Path,
        stage: HelperStage,
    ) -> std::io::Result<ExtractedImages> {
        make_empty_folder(staging_dir)?;
        payload_archive::unpack_targz(payload_path, staging_dir)?;
        let app = payload_archive::find_single_app(staging_dir)?;

        // Outside the `.app`: its swap deletes the staged tree. Written as a fresh `owner`-owned 0755 file, so only the
        // binary's bytes reach what root runs.
        let binary = read_vouched_file(&app.join(HELPER_IN_APP))?;
        let [helper] = OwnedFile::open([&stage.path], stage.owner)?;
        helper.write(&binary, 0o755)?;
        Ok(ExtractedImages {
            staging_dir: staging_dir.to_owned(),
            app,
            helper: StagedHelper::new(stage),
        })
    }
}

#[cfg(test)]
#[path = "extract_tests.rs"]
mod extract_tests;
