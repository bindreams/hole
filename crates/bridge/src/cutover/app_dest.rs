//! Root-trusted validation of the macOS `.app` swap target. The cutover's
//! `RENAME_SWAP` exchanges the destination bundle's directory entry and then
//! deletes the swapped-out original, so a caller-supplied `app_dest` is a
//! root-level destroy/replace primitive. The unprivileged GUI is the attacker in
//! the bridge's trust model: its `current_exe`-derived path is a HINT, never a
//! trust anchor. The bridge validates that the bundle already present at
//! `app_dest` is genuinely Hole (`CFBundleIdentifier == com.hole.app`) before
//! swapping onto it.

use std::path::{Path, PathBuf};

/// Hole's bundle identifier, which a released Hole is also signed as.
pub(crate) const HOLE_BUNDLE_ID: &str = "com.hole.app";

/// The answer for a destination that is not a Hole bundle the bridge can read.
const NOT_HOLE: &str = "the swap target is not a readable Hole bundle";

/// Randomized App Translocation root: a quarantined/relocated copy runs from
/// here, never the canonical install. A swap target under it is a tell of an
/// attacker-staged copy, not the real `/Applications` bundle.
const TRANSLOCATION_PREFIX: &str = "/private/var/folders/";

/// Why an update's destination is refused. No text holds the path, since the answer and bridge.log show it.
#[derive(Debug, thiserror::Error)]
pub enum DestinationError {
    #[error("the update names no destination")]
    Missing,
    #[error("the update's destination is a translocated copy")]
    Translocated,
    #[error("the update's destination is not an app bundle")]
    NotAnApp,
    #[error("{NOT_HOLE}")]
    NotHole,
    /// Its volume cannot swap atomically.
    #[error(transparent)]
    Volume(std::io::Error),
}

/// Derive the `.app` bundle root from the GUI's `current_exe`
/// (`<bundle>/Contents/MacOS/<exe>`). Pure string walk; returns `None` if `exe`
/// is not inside a `.app/Contents/MacOS/` layout.
pub fn resolve_app_dest_from_exe(exe: &Path) -> Option<PathBuf> {
    let macos = exe.parent()?; // <bundle>/Contents/MacOS
    let contents = macos.parent()?; // <bundle>/Contents
    let bundle = contents.parent()?; // <bundle>
    if macos.file_name()? != "MacOS" || contents.file_name()? != "Contents" {
        return None;
    }
    if bundle.extension()? != "app" {
        return None;
    }
    Some(bundle.to_path_buf())
}

/// Validate that `dest` is a genuine, canonically-installed Hole bundle safe to
/// swap onto: it exists, is a `.app`, is not an App-Translocation copy, and its
/// `Contents/Info.plist` declares `CFBundleIdentifier == com.hole.app`.
///
/// A destination that is missing, cannot be read or is not Hole gets one answer, [`DestinationError::NotHole`]. The
/// cause is a debug line.
///
/// Call it off the async runtime.
pub fn validate_app_dest(dest: &Path) -> Result<(), DestinationError> {
    if dest.starts_with(TRANSLOCATION_PREFIX) {
        return Err(DestinationError::Translocated);
    }
    if dest.extension().and_then(|e| e.to_str()) != Some("app") {
        return Err(DestinationError::NotAnApp);
    }
    match bundle_id(dest) {
        Ok(Some(id)) if id == HOLE_BUNDLE_ID => return Ok(()),
        Ok(id) => tracing::debug!(?id, "the update's destination is another bundle"),
        Err(e) => tracing::debug!(
            error = &e as &dyn std::error::Error,
            "the bundle at the update's destination cannot be read"
        ),
    }
    Err(DestinationError::NotHole)
}

/// The `CFBundleIdentifier` of the bundle at `bundle`, or `None` if its `Info.plist` has none.
fn bundle_id(bundle: &Path) -> std::io::Result<Option<String>> {
    let file = util::dir::open_regular(&bundle.join("Contents").join("Info.plist"))?;
    // The `plist` crate reads both the XML and the binary form a real `.app` can ship.
    let plist = plist::Value::from_reader(std::io::BufReader::new(file)).map_err(std::io::Error::other)?;
    let id = plist.as_dictionary().and_then(|root| root.get("CFBundleIdentifier"));
    Ok(id.and_then(plist::Value::as_string).map(str::to_owned))
}

#[cfg(test)]
#[path = "app_dest_tests.rs"]
mod app_dest_tests;
