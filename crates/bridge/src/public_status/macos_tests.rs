use std::fs::File;
use std::path::Path;

use cosca::identity::{Liveness, ProcessId, Resolved};

use super::*;
use crate::public_status::public_status_tests::connected;
use crate::test_support::macos_files::me;

/// A place for the public status that is the test's own: a temporary folder.
pub(crate) struct StatusPlace {
    folder: tempfile::TempDir,
}

impl StatusPlace {
    pub(crate) fn new(_test: &str) -> Self {
        let folder = tempfile::tempdir().expect("make the folder");
        Self { folder }
    }

    pub(crate) fn folder(&self) -> &Path {
        self.folder.path()
    }

    pub(crate) fn file(&self) -> PathBuf {
        self.folder().join("status.json")
    }

    /// What another process finds the place by.
    pub(crate) fn name(&self) -> String {
        self.folder().to_str().expect("a UTF-8 path").to_owned()
    }

    pub(crate) fn writer_at(name: &str) -> StatusWriter {
        let folder = Dir::open(Path::new(name), false, None).expect("open the folder");
        StatusWriter::owned_by(me(), folder)
    }

    pub(crate) fn writer(&self) -> StatusWriter {
        Self::writer_at(&self.name())
    }

    pub(crate) fn reader(&self) -> StatusReader {
        StatusReader::of_the_account(me().0, self.folder().to_path_buf())
    }

    /// The line as any other program would read it.
    pub(crate) fn text(&self) -> Option<String> {
        std::fs::read_to_string(self.file()).ok()
    }

    pub(crate) fn put_text(&self, text: &str) {
        std::fs::write(self.file(), text).expect("write the file");
    }

    pub(crate) fn hold_open(&self) -> File {
        File::open(self.file()).expect("open the file to read")
    }

    /// What [`Self::warn_and_refuse`]'s writer logs with each write.
    pub(crate) const WRITE_WARNING: &str = "chown failed";

    /// A writer that logs a warning with each write, and this place, which refuses the write: an ordinary account cannot
    /// give a file to root, and a folder has taken the file's name.
    pub(crate) fn warn_and_refuse(&self) -> (StatusWriter, impl Sized) {
        std::fs::create_dir(self.file()).expect("take the file's name");
        let folder = Dir::open(self.folder(), false, None).expect("open the folder");
        (StatusWriter::owned_by((0, 0), folder), ())
    }

    /// Nobody can change or remove the line until what is returned drops.
    pub(crate) fn refuse(&self) -> Refused {
        let folder = self.folder().to_path_buf();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o500)).expect("close the folder");
        Refused(folder)
    }
}

pub(crate) struct Refused(PathBuf);

impl Drop for Refused {
    fn drop(&mut self) {
        std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700)).expect("open the folder");
    }
}

pub(crate) fn start_time_of_this_process() -> u64 {
    // SAFETY: all zeroes is a valid `proc_bsdinfo`.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let pid = std::process::id() as libc::c_int;
    // SAFETY: `info` is live for the call and holds `size` bytes.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            std::ptr::from_mut(&mut info).cast(),
            size,
        )
    };
    assert_eq!(written, size, "this process's start: {}", io::Error::last_os_error());
    info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec
}

/// A reader believes a line only if it sees that the line's process runs, and the service's is root's.
#[skuld::test]
fn an_ordinary_account_sees_that_a_root_process_lives() {
    assert_ne!(me().0, 0, "run this as an ordinary account: root sees every process");

    let Resolved::Found(launchd) = ProcessId::of(1) else {
        panic!("launchd, a root process, is not found");
    };

    assert_eq!(launchd.is_alive(), Liveness::Alive);
}

#[skuld::test]
fn every_account_reads_the_file_and_no_other_writes_it() {
    let place = StatusPlace::new("mode");

    place.writer().publish(&connected()).unwrap();

    let mode = std::fs::metadata(place.file()).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o644, "{mode:o}");
}

#[skuld::test]
fn a_second_name_changes_nothing() {
    let place = StatusPlace::new("second-name");
    let publication = connected();
    place.writer().publish(&publication).unwrap();

    std::fs::hard_link(place.file(), place.folder().join("other")).unwrap();

    assert_eq!(place.reader().read(), Some(publication));
}

#[skuld::test]
fn a_file_of_another_owner_is_not_read() {
    let place = StatusPlace::new("another-owner");
    place.writer().publish(&connected()).unwrap();
    assert!(place.reader().read().is_some());

    let reader = StatusReader::of_the_account(me().0 + 1, place.folder().to_path_buf());

    assert_eq!(reader.read(), None);
}
