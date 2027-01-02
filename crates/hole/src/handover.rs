//! The way of a request to the elevated helper that sends it, and back while the administrator prompt is open.
//!
//! The request is a file. Who has it is decided by one claim file beside it, which each side creates as new: the one
//! that succeeds has the request. The helper claims it just before it sends, and leaves its claim behind if it does. The
//! app claims it to take the request back, deletes it, and only then gives the name of the claim free: a helper that
//! comes later can claim, and finds no request. Deleting the file decides nothing by itself, since two deletions of one
//! file can both succeed.
//!
//! The folder is the person's and the helper is elevated, so both sides go through [`Dir`], which follows no link that
//! leads out of it.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};

use hole_common::protocol::BridgeRequest;
use util::dir::{Dir, EntryKind, OpenFile};

fn claim_name(request: &OsStr) -> OsString {
    let mut name = request.to_owned();
    name.push(".claim");
    name
}

/// Whether the one who calls this has the claim: the other side did not create it before.
fn create_claim(folder: &Dir, name: &OsStr) -> io::Result<bool> {
    match folder.open_file(name, OpenFile::CreateNew { mode: 0o600 }) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        // The other side is giving it free at this moment.
        Err(e) if is_going(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Whether a create failed since the file of that name is being deleted.
fn is_going(error: &io::Error) -> bool {
    #[cfg(windows)]
    return util::dir::is_deleted(error);
    // A deleted file's name is free at once.
    #[cfg(unix)]
    {
        let _ = error;
        false
    }
}

// The app's side ======================================================================================================

/// A request left for the elevated helper. Dropped once the helper has ended, it deletes what is left of it.
pub struct Handover {
    path: PathBuf,
    folder: Dir,
    request: OsString,
    claim: OsString,
}

impl std::fmt::Debug for Handover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handover")
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

impl Handover {
    /// Writes `request` to a temp file that only this account can read. Its handle is closed, so that the helper can
    /// open it (Windows).
    pub fn write(request: &BridgeRequest) -> io::Result<Self> {
        use io::Write;
        let mut file = tempfile::NamedTempFile::new()?;
        serde_json::to_writer(&mut file, request).map_err(io::Error::other)?;
        file.flush()?;
        let file = file.into_temp_path();
        let (folder, request) = open_parent(&file)?;
        let (request, claim) = (request.to_owned(), claim_name(request));
        let path = file.keep().map_err(|e| e.error)?;
        Ok(Self {
            path,
            folder,
            request,
            claim,
        })
    }

    /// The request file, for the helper.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Takes the request back. `false` if the helper has it, or may have it: the claim could not be made.
    pub fn take_back(&self) -> bool {
        let claim = match self.claim() {
            Ok(Some(claim)) => claim,
            Ok(None) => return false,
            Err(e) => {
                tracing::error!(
                    error = &e as &dyn std::error::Error,
                    "could not claim a request back from the elevated helper"
                );
                return false;
            }
        };
        match claim.delete_request() {
            Ok(deleted) => deleted.free_claim(),
            // The claim stays, and keeps the helper from sending it.
            Err(e) => tracing::warn!(
                error = &e as &dyn std::error::Error,
                "could not delete a request that was taken back"
            ),
        }
        true
    }

    /// `None` if the helper has the request.
    fn claim(&self) -> io::Result<Option<AppClaim<'_>>> {
        Ok(create_claim(&self.folder, &self.claim)?.then_some(AppClaim(self)))
    }
}

/// The app has the request, and its file is still there.
struct AppClaim<'a>(&'a Handover);

impl<'a> AppClaim<'a> {
    fn delete_request(self) -> io::Result<DeletedRequest<'a>> {
        self.0.folder.unlink(&self.0.request)?;
        Ok(DeletedRequest(self.0))
    }
}

/// The app has deleted the request. Only now may the helper be able to claim it.
struct DeletedRequest<'a>(&'a Handover);

impl DeletedRequest<'_> {
    fn free_claim(self) {
        if let Err(e) = self.0.folder.unlink(&self.0.claim) {
            tracing::warn!(
                error = &e as &dyn std::error::Error,
                "could not delete the claim of a request"
            );
        }
    }
}

impl Drop for Handover {
    fn drop(&mut self) {
        match self.folder.unlink(&self.request) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            // The claim stays, and keeps a helper from sending it.
            Err(e) => {
                tracing::warn!(error = &e as &dyn std::error::Error, "could not delete a request file");
                return;
            }
        }
        match self.folder.unlink(&self.claim) {
            Ok(()) => {}
            // There is none unless the helper, or a failed deletion, left it.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(
                error = &e as &dyn std::error::Error,
                "could not delete the claim of a request that is over"
            ),
        }
    }
}

// The helper's side ===================================================================================================

/// Why a request file could not be taken. Nothing of the request is sent.
#[derive(Debug, thiserror::Error)]
pub enum TakeError {
    #[error("failed to open the folder of the request file {}", path.display())]
    Folder { path: PathBuf, source: io::Error },
    #[error("failed to claim the request file {}", path.display())]
    Claim { path: PathBuf, source: io::Error },
    #[error("failed to read request file {}", path.display())]
    Read { path: PathBuf, source: io::Error },
    /// Never holds the parser's own error: that echoes the input around the failure, and the file may hold a password
    /// and a server address. Nothing behind this redacts them, since redaction is armed from a parsed request.
    #[error("invalid request JSON in {}: {reason}", path.display())]
    Invalid { path: PathBuf, reason: String },
}

/// What a helper found at the path of a request.
#[derive(Debug, PartialEq)]
pub enum TakeOutcome {
    /// To be sent now. The file is deleted.
    Request(BridgeRequest),
    /// A claim is there: the app is taking the request back, or a helper has sent it.
    Claimed,
    /// No file is there: the app has taken the request back, or there never was one.
    NotThere,
}

/// Takes the request at `path`. Only one that is to be sent leaves a claim.
pub fn take(path: &Path) -> Result<TakeOutcome, TakeError> {
    let helper = Helper::at(path)?;
    if !helper.claim()? {
        return Ok(TakeOutcome::Claimed);
    }
    let read = helper.read();
    if let Ok(Some(request)) = read {
        return Ok(TakeOutcome::Request(request));
    }
    helper.free_claim();
    read.map(|_| TakeOutcome::NotThere)
}

/// The request file at `path`, and the folder it is in.
struct Helper<'a> {
    path: &'a Path,
    folder: Dir,
    name: &'a OsStr,
}

impl<'a> Helper<'a> {
    fn at(path: &'a Path) -> Result<Self, TakeError> {
        let (folder, name) = open_parent(path).map_err(|source| TakeError::Folder {
            path: path.to_owned(),
            source,
        })?;
        Ok(Self { path, folder, name })
    }

    /// Whether the helper now has the request, if it is still there.
    fn claim(&self) -> Result<bool, TakeError> {
        create_claim(&self.folder, &claim_name(self.name)).map_err(|source| TakeError::Claim {
            path: self.path.to_owned(),
            source,
        })
    }

    fn free_claim(&self) {
        if let Err(e) = self.folder.unlink(&claim_name(self.name)) {
            tracing::warn!(
                error = &e as &dyn std::error::Error,
                "could not delete the claim of a request that is not sent"
            );
        }
    }

    /// The request, or `None` if its file is not there.
    fn read(&self) -> Result<Option<BridgeRequest>, TakeError> {
        let content = match self.folder.reader().and_then(|folder| folder.read(self.name)) {
            Ok(content) => content,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(TakeError::Read {
                    path: self.path.to_owned(),
                    source,
                })
            }
        };
        // The app deletes it too, unless it has crashed.
        if let Err(e) = self.folder.unlink(self.name) {
            tracing::debug!(
                error = &e as &dyn std::error::Error,
                "could not delete the request file"
            );
        }
        let request = serde_json::from_slice(&content).map_err(|e| TakeError::Invalid {
            path: self.path.to_owned(),
            reason: hole_common::config::describe_parse_error(&e).to_string(),
        })?;
        Ok(Some(request))
    }
}

/// Replaces the file the app made at `path` with one that holds `bytes`. An error if no file of that name is there: the
/// app has stopped waiting for it, and nothing else may be written to.
pub fn write_back(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let (folder, name) = open_parent(path)?;
    match folder.kind_of(name)? {
        Some(EntryKind::File) => {}
        Some(EntryKind::Symlink | EntryKind::Directory | EntryKind::Other) | None => {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the app's result file is not there",
            ))
        }
    }
    let owner = folder.owner_of(name)?;
    folder.write_atomic(name, bytes, owner, |_| Ok(()))
}

/// The folder of the file at `path`, for the elevated helper too, and the name in it.
pub(crate) fn open_parent(path: &Path) -> io::Result<(Dir, &OsStr)> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    Ok((Dir::open(parent, false, None)?, name))
}

#[cfg(test)]
#[path = "handover_tests.rs"]
mod handover_tests;
