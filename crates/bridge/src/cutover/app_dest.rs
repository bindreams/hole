//! Root-trusted validation of the macOS `.app` swap target. The cutover's
//! `RENAME_SWAP` exchanges the destination bundle's directory entry and then
//! deletes the swapped-out original, so a caller-supplied `app_dest` is a
//! root-level destroy/replace primitive. The unprivileged GUI is the attacker in
//! the bridge's trust model: its `current_exe`-derived path is a HINT, never a
//! trust anchor. The bridge validates that the bundle already present at
//! `app_dest` is genuinely Hole (`CFBundleIdentifier == com.hole.app`) before
//! swapping onto it.

use std::path::{Path, PathBuf};

/// The bundle identity the swap target must already carry to be trusted.
const HOLE_BUNDLE_ID: &str = "com.hole.app";

/// The answer for a destination that is not a Hole bundle the bridge can read.
const NOT_HOLE: &str = "the swap target is not a readable Hole bundle";

/// Randomized App Translocation root: a quarantined/relocated copy runs from
/// here, never the canonical install. A swap target under it is a tell of an
/// attacker-staged copy, not the real `/Applications` bundle.
const TRANSLOCATION_PREFIX: &str = "/private/var/folders/";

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
/// A destination that is missing, cannot be read or is not Hole gets one answer, [`NOT_HOLE`].
///
/// Call it off the async runtime.
pub fn validate_app_dest(dest: &Path) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};

    if dest.starts_with(TRANSLOCATION_PREFIX) {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            format!("refusing an App-Translocation swap target: {dest:?}"),
        ));
    }
    if dest.extension().and_then(|e| e.to_str()) != Some("app") {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!("swap target is not a `.app` bundle: {dest:?}"),
        ));
    }
    if bundle_id(dest).as_deref() != Some(HOLE_BUNDLE_ID) {
        return Err(Error::new(ErrorKind::InvalidInput, NOT_HOLE));
    }
    Ok(())
}

/// The `CFBundleIdentifier` of the bundle at `bundle`, if its `Info.plist` can be read and has one.
fn bundle_id(bundle: &Path) -> Option<String> {
    let file = super::caller_file::open_regular(&bundle.join("Contents").join("Info.plist")).ok()?;
    // The `plist` crate reads both the XML and the binary form a real `.app` can ship.
    let plist = plist::Value::from_reader(std::io::BufReader::new(file)).ok()?;
    let id = plist.as_dictionary()?.get("CFBundleIdentifier")?.as_string()?;
    Some(id.to_owned())
}

#[cfg(test)]
#[path = "app_dest_tests.rs"]
mod app_dest_tests;
