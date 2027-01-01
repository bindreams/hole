use std::mem::ManuallyDrop;

use windows::Win32::Foundation::FILETIME;
use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
use windows_registry::{Key, CURRENT_USER};

use super::{remove_key, Place, StatusReader, StatusWriter};
use crate::public_status::public_status_tests::connected;
use crate::test_support::registry_scratch::ScratchKey;

/// A place for the public status that is the test's own: a registry key under HKCU.
pub(crate) struct StatusPlace {
    /// Stands in for `SOFTWARE`.
    above: ScratchKey,
}

impl StatusPlace {
    /// The key itself is not there yet.
    pub(crate) fn new(test: &str) -> Self {
        let (above, _key) = ScratchKey::created("public-status", test);
        Self { above }
    }

    /// What another process finds the place by.
    pub(crate) fn name(&self) -> String {
        format!(r"{}\Hole", self.above.path())
    }

    pub(crate) fn writer_at(name: &str) -> StatusWriter {
        StatusWriter::under(|| CURRENT_USER, name)
    }

    pub(crate) fn writer(&self) -> StatusWriter {
        Self::writer_at(&self.name())
    }

    pub(crate) fn reader(&self) -> StatusReader {
        StatusReader::under(|| CURRENT_USER, self.name())
    }

    /// The line as any other program would read it.
    pub(crate) fn text(&self) -> Option<String> {
        CURRENT_USER.open(self.name()).ok()?.get_string("Status").ok()
    }

    pub(crate) fn put_text(&self, text: &str) {
        let key = CURRENT_USER.create(self.name()).expect("make the key");
        key.set_string("Status", text).expect("set the value");
    }

    pub(crate) fn hold_open(&self) -> Key {
        CURRENT_USER.open(self.name()).expect("open the key to read")
    }

    /// What [`Self::warn_and_refuse`]'s writer logs with each write.
    pub(crate) const WRITE_WARNING: &str = "the write warns";

    /// A writer that logs a warning with each write, and this place, which refuses the write until what is returned
    /// drops.
    pub(crate) fn warn_and_refuse(&self) -> (StatusWriter, Refused) {
        CURRENT_USER.create(self.name()).expect("make the key");
        let root = || {
            tracing::warn!("{}", Self::WRITE_WARNING);
            CURRENT_USER
        };
        (StatusWriter::under(root, self.name()), self.refuse())
    }

    /// Nobody can change or remove the line until what is returned drops.
    pub(crate) fn refuse(&self) -> Refused {
        let key = self.above.child("Hole");
        key.set_dacl("D:(A;;KR;;;WD)");
        Refused(ManuallyDrop::new(key))
    }
}

/// Dropped, a [`ScratchKey`] removes its key, which is to stay here.
pub(crate) struct Refused(ManuallyDrop<ScratchKey>);

impl Drop for Refused {
    fn drop(&mut self) {
        self.0.set_dacl("D:(A;;KA;;;WD)");
    }
}

pub(crate) fn start_time_of_this_process() -> u64 {
    let (mut created, mut other) = (FILETIME::default(), [FILETIME::default(); 3]);
    let [exited, kernel, user] = &mut other;
    // SAFETY: the pseudo-handle needs no close, and every pointer is live for the call.
    unsafe { GetProcessTimes(GetCurrentProcess(), &mut created, exited, kernel, user) }.expect("this process's times");
    u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime)
}

#[skuld::test]
fn a_line_longer_than_the_first_buffer_is_read_whole() {
    let place = StatusPlace::new("long");
    let publication = connected();
    place.writer().publish(&publication).unwrap();
    let text = place.text().unwrap();
    for length in [1_000, 100_000] {
        let new_field = format!(r#"{{"new":"{}","#, "x".repeat(length));

        place.put_text(&text.replacen('{', &new_field, 1));

        assert_eq!(place.reader().read(), Some(publication.clone()), "{length}");
    }
}

#[skuld::test]
fn a_value_of_another_type_is_not_current() {
    let place = StatusPlace::new("type");
    place.writer().publish(&connected()).unwrap();
    let text = place.text().unwrap();
    assert!(place.reader().read().is_some());

    let key = CURRENT_USER.create(place.name()).unwrap();
    key.set_expand_string("Status", &text).unwrap();

    assert_eq!(place.reader().read(), None);
}

#[skuld::test]
fn a_deleted_key_comes_back_with_the_next_line() {
    let place = StatusPlace::new("deleted");
    let writer = place.writer();
    writer.publish(&connected()).unwrap();
    CURRENT_USER.remove_tree(place.name()).unwrap();
    assert_eq!(place.text(), None, "precondition: the key is gone");

    let next = connected();
    writer.publish(&next).unwrap();

    assert_eq!(place.reader().read(), Some(next));
}

/// A key that is not would outlast a restart of the computer. Only in a volatile one is a lasting key refused.
#[skuld::test]
fn the_key_goes_when_the_computer_restarts() {
    use windows::Win32::Foundation::ERROR_CHILD_MUST_BE_VOLATILE;
    let place = StatusPlace::new("volatile");
    place.writer().publish(&connected()).unwrap();

    let error = CURRENT_USER
        .create(format!(r"{}\lasting", place.name()))
        .expect_err("the key is volatile");

    let code = crate::service_scm::call_error::win32_code_of_hresult(error.code().0);
    assert_eq!(code, ERROR_CHILD_MUST_BE_VOLATILE.0);
}

#[skuld::test]
fn an_uninstall_after_a_kill_leaves_nothing() {
    let scratch = StatusPlace::new("uninstall");
    let place = Place {
        root: || CURRENT_USER,
        path: scratch.name(),
    };
    scratch.writer().publish(&connected()).unwrap();

    remove_key(&place).unwrap();

    assert!(CURRENT_USER.open(scratch.name()).is_err());
    assert!(scratch.above.exists(), "only the key itself goes");
    remove_key(&place).expect("there is none");
}
