//! The `--end-processes` mode: the uninstall's pass over an image's processes, run as whoever starts this, without the
//! debug privilege, as the MSI runs `hole end-processes`.

use std::ffi::OsString;
use std::path::PathBuf;

use hole_bridge::platform::os::end_processes_running;

use super::{debug_privilege, scan};

/// `<image> <out-file> <done-event>`. Writes the caller and the outcome to `<out-file>`, one line each, then signals
/// `done-event`.
pub fn run(mut args: impl Iterator<Item = OsString>) {
    let image = PathBuf::from(args.next().expect("--end-processes takes an image"));
    let out = PathBuf::from(args.next().expect("--end-processes takes an output file"));
    let done = args.next().expect("--end-processes takes an event");
    let done = done.into_string().expect("event name is UTF-8");

    scan::report_to(&out, Some(done), || {
        debug_privilege::remove();
        let outcome = end_processes_running(&image);
        format!("caller: {}\noutcome: {outcome:?}\n", scan::caller_sid())
    });
}
