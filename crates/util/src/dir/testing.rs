// `mklink /J` makes a junction, the link an unprivileged user can create; `std` has no call for it.
#![allow(clippy::disallowed_methods)] // test fixtures, never privileged

//! Fixtures for tests of code that walks a path through [`Dir`](super::Dir): a link a user could have
//! planted, a folder a user owns, and a folder the system owns that the test may nonetheless write in.
//!
//! A test cannot make a link or folder that belongs to another principal without being privileged, and
//! a privileged test run would make every one of them the system's own. So each fixture hands what it
//! makes to an *unprivileged* owner whoever runs the test: a runner who is one already (unix: not
//! root; Windows: not elevated) owns it; a privileged one (root; an elevated Windows token, whose files
//! belong to Administrators) gives it away (`nobody`; the `Users` group).

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(target_os = "macos")]
mod access_list;
#[cfg(target_os = "macos")]
pub use access_list::{access_list_of, add_to_access_list, run};

/// Makes `path`, or the link itself if it is one, belong to an unprivileged principal.
pub fn own(path: &Path) {
    platform::own(path);
}

/// Closes the folder `dir` to others, as a state folder is: a temporary one is open to them. What is in it stays as it is.
#[cfg(unix)]
pub fn close_to_others(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// Holds this process to access lists from now on. With the backup and restore privileges enabled Windows lets it past
/// them, and an elevated Git Bash enables both for what it starts, which is how CI runs the tests.
#[cfg(windows)]
pub fn obey_access_lists() {
    platform::obey_access_lists();
}

/// Gives the file `path` to the account this process runs as. Windows only: an elevated process's files belong to
/// Administrators, and on unix a process's files are its account's.
#[cfg(windows)]
pub fn give_to_this_account(path: &Path) {
    platform::give_to_this_account(path);
}

/// Gives `path` to the Administrators group. The process must be elevated: a token may only name an owner it holds. An
/// elevated process's files are not always that group's by themselves: on GitHub's Windows runners they are the user's.
#[cfg(windows)]
pub fn give_to_administrators(path: &Path) {
    platform::give_to_administrators(path);
}

/// Whether `path` belongs to the system (unix: root; Windows: SYSTEM, Administrators or TrustedInstaller).
pub fn is_the_systems(path: &Path) -> bool {
    platform::is_the_systems(path)
}

/// Creates the directory `path` (and the folders above it) owned by an unprivileged principal.
pub fn user_dir(path: &Path) {
    std::fs::create_dir_all(path).unwrap();
    own(path);
}

/// A link to the directory `target` at `link`, owned by an unprivileged principal: unix a symlink,
/// Windows a junction.
pub fn plant_link(target: &Path, link: &Path) {
    platform::link(target, link);
    own(link);
}

/// A link at `base/state` to the folder the system owns that anyone may write in, owned by an unprivileged
/// principal: the state directory a user could make a privileged step walk into. Returns the link.
pub fn state_dir_linked_to_a_system_folder(base: &Path) -> PathBuf {
    let link = base.join("state");
    plant_link(SystemScratch::new().root(), &link);
    link
}

/// A folder nobody may add a file or a subfolder to, until the guard drops: the state of a `ProgramData` folder whose
/// ACL a machine tightened, which a reader can still read from. Windows only; on unix an open directory carries no
/// such right.
#[cfg(windows)]
#[must_use = "the folder is writable again when this drops"]
pub struct AddDenied(PathBuf);

#[cfg(windows)]
impl AddDenied {
    /// `*S-1-1-0` is Everyone; `WD` adds a file, `AD` a subfolder.
    pub fn to(dir: &Path) -> AddDenied {
        platform::icacls(dir, &["/deny", "*S-1-1-0:(WD,AD)"]);
        AddDenied(dir.to_path_buf())
    }
}

#[cfg(windows)]
impl Drop for AddDenied {
    fn drop(&mut self) {
        platform::icacls(&self.0, &["/remove:d", "*S-1-1-0"]);
    }
}

/// What a user can plant at the name a privileged reader reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlantedName {
    /// A symbolic link to a valid file elsewhere.
    SymlinkToFile,
    /// A FIFO nobody writes to: a read of it by name waits for a writer that never comes.
    #[cfg(unix)]
    Fifo,
    /// A second name for a valid file elsewhere (a hard link). The file belongs to whoever runs the test, so this
    /// name is refused when the runner is the system ([`runner_is_the_system`]: the file keeps its owner and the
    /// planted name gives it a second link), and is the runner's own file, read, when it is a user.
    HardLink,
}

/// One privileged reader of the file `file` in a state directory, for [`planted_name_is_not_read`].
pub struct Reader<'a> {
    /// The file the reader reads.
    pub file: &'a str,
    /// Writes a valid file `file` into the directory it is given: one whose content the reader reports.
    pub write_valid: &'a dyn Fn(&Path),
    /// Reads the directory and says whether it reported the content `write_valid` wrote.
    pub reads_it: &'a dyn Fn(&Path) -> bool,
}

/// Whether the files a test makes belong to the system (root, or an elevated token on Windows) and not to a user.
pub fn runner_is_the_system() -> bool {
    platform::runner_is_the_system()
}

/// Plants `kind` at the free name `at`: a link to the file `victim`, or a FIFO, which leads nowhere.
pub fn plant(kind: PlantedName, victim: &Path, at: &Path) {
    match kind {
        PlantedName::SymlinkToFile => platform::file_link(victim, at),
        #[cfg(unix)]
        PlantedName::Fifo => platform::fifo(at),
        PlantedName::HardLink => std::fs::hard_link(victim, at).unwrap(),
    }
}

/// Plants `kind` at the reader's file in a fresh state directory below `scratch` (an empty folder the test owns), then
/// reads it. `Err` if the reader reported the valid file the name leads to (it read through a link), or if the
/// control read of a real valid file did not report it. A reader that opens a FIFO by name waits here forever.
/// [`PlantedName::HardLink`] is the exception: it is read when the runner is a user (see there), so for a user the
/// reader must report it, and `Err` is the reader not doing so.
pub fn planted_name_is_not_read(scratch: &Path, kind: PlantedName, reader: &Reader) -> Result<(), String> {
    let real = scratch.join("real");
    let state = scratch.join("state");
    std::fs::create_dir(&real).map_err(|err| err.to_string())?;
    std::fs::create_dir(&state).map_err(|err| err.to_string())?;
    (reader.write_valid)(&real);
    if !(reader.reads_it)(&real) {
        return Err(format!("control: the reader did not report the valid {}", reader.file));
    }
    let at = state.join(reader.file);
    plant(kind, &real.join(reader.file), &at);
    let expected = !(matches!(kind, PlantedName::HardLink) && !runner_is_the_system());
    match ((reader.reads_it)(&state), expected) {
        (true, true) => Err(format!(
            "{kind:?} planted at {}: the reader read through it",
            reader.file
        )),
        (false, false) => Err(format!(
            "{kind:?} planted at {}: the reader did not read the runner's own file",
            reader.file
        )),
        _ => Ok(()),
    }
}

/// Runs `f` as a caller that is not root. Root passes every permission check, so a test of what a walk needs from an
/// unprivileged caller (search without read) proves nothing as root. For root: everything below `root` is given to
/// `nobody`, a forked child drops to `nobody` and runs `f`, and a panic in `f` is a panic here. `f` is a test body, so
/// it allocates in the child; a test process whose other threads sit idle can fork safely.
#[cfg(unix)]
pub fn as_unprivileged(root: &Path, f: impl FnOnce()) {
    platform::as_unprivileged(root, f);
}

/// Runs `f` on a new thread whose token is the process token with every privilege removed, and returns what it
/// returns; a panic in `f` is a panic here. A reader holding backup rights (an elevated runner) reads a file through a
/// holder that denies sharing, because [`Dir`](super::Dir) opens with backup intent; a test that expects the holder to
/// refuse reads as this thread. Thread-scoped: the process token and every other thread are untouched.
#[cfg(windows)]
pub fn as_unprivileged_thread<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    platform::as_unprivileged_thread(f)
}

/// Opens `path` for reading and denies every other opener, this process included, until the file drops. Windows only:
/// a reader without backup rights then fails to open it with a sharing violation.
#[cfg(windows)]
pub fn held_without_sharing(path: &Path) -> std::fs::File {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(path)
        .unwrap_or_else(|err| panic!("hold {path:?} without sharing: {err}"))
}

/// Runs `f` while no read of `path` succeeds, for a caller of any rights. `f` ends every thread it starts.
pub fn while_its_reads_fail(path: &Path, f: impl FnOnce()) {
    #[cfg(windows)]
    {
        let held = std::fs::File::open(path).unwrap();
        // Of the whole file, and mandatory for every other handle.
        held.lock().unwrap();
        f();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |mode| std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        mode(0);
        as_unprivileged(path.parent().unwrap(), f);
        mode(0o600);
    }
}

/// Marks `path` for deletion through a handle, and returns that handle: the file stays at its name until it closes,
/// and an open of the name answers `Access is denied`, which the Win32 code alone cannot tell from a real denial. The
/// plain delete calls remove the name at once on current Windows, so the mark is set through the handle.
#[cfg(windows)]
pub fn delete_pending(path: &Path) -> std::fs::File {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        FileDispositionInfo, SetFileInformationByHandle, DELETE, FILE_DISPOSITION_INFO,
    };
    let marked = std::fs::OpenOptions::new().access_mode(DELETE.0).open(path).unwrap();
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: `info` is a valid `FILE_DISPOSITION_INFO` of the size passed.
    unsafe {
        SetFileInformationByHandle(
            HANDLE(marked.as_raw_handle()),
            FileDispositionInfo,
            (&raw const info).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    }
    .unwrap();
    marked
}

/// A name nothing in a folder the system owns has, removed again when dropped: the place to look for what a
/// walk wrongly made in that folder.
pub struct SystemScratch {
    root: PathBuf,
    name: String,
}

impl SystemScratch {
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        SystemScratch {
            root: platform::system_scratch(),
            name: format!(
                "hole-dir-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ),
        }
    }

    /// The folder the system owns and anyone may write in.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The name in [`Self::root`] that must stay free.
    pub fn name(&self) -> &OsStr {
        OsStr::new(&self.name)
    }

    /// Where the name would be.
    pub fn path(&self) -> PathBuf {
        self.root.join(&self.name)
    }
}

impl Default for SystemScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SystemScratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.path());
    }
}

#[cfg(unix)]
mod platform {
    use std::path::{Path, PathBuf};

    /// The uid root gives a path to.
    const NOBODY: u32 = 65534;

    pub(super) fn own(path: &Path) {
        // SAFETY: geteuid takes no arguments and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            std::os::unix::fs::lchown(path, Some(NOBODY), Some(NOBODY)).unwrap();
        }
    }

    pub(super) fn is_the_systems(path: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(path).unwrap().uid() == 0
    }

    /// Gives `path` and everything below it to `nobody`, links included and not followed.
    fn give_tree(path: &Path) {
        std::os::unix::fs::lchown(path, Some(NOBODY), Some(NOBODY)).unwrap();
        if !std::fs::symlink_metadata(path).unwrap().is_dir() {
            return;
        }
        for entry in std::fs::read_dir(path).unwrap() {
            give_tree(&entry.unwrap().path());
        }
    }

    pub(super) fn as_unprivileged(root: &Path, f: impl FnOnce()) {
        // SAFETY: geteuid takes no arguments and cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            return f();
        }
        give_tree(root);
        // SAFETY: the child runs only what is below and ends with `_exit`.
        match unsafe { libc::fork() } {
            -1 => panic!("fork: {}", std::io::Error::last_os_error()),
            0 => {
                // SAFETY: plain syscalls with valid arguments; the group list is emptied before the ids change.
                let dropped = unsafe {
                    libc::setgroups(0, std::ptr::null()) == 0
                        && libc::setgid(NOBODY) == 0
                        && libc::setuid(NOBODY) == 0
                        && libc::geteuid() == NOBODY
                };
                let code = match dropped {
                    false => 2,
                    true => match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
                        Ok(()) => 0,
                        Err(_) => 1,
                    },
                };
                // SAFETY: ends the child without running the parent's destructors or its test harness.
                unsafe { libc::_exit(code) }
            }
            child => {
                let mut status = 0;
                // SAFETY: `child` is this process's own child and `status` is a valid out-pointer.
                while unsafe { libc::waitpid(child, &mut status, 0) } == -1 {
                    let err = std::io::Error::last_os_error();
                    assert_eq!(err.kind(), std::io::ErrorKind::Interrupted, "waitpid: {err}");
                }
                assert!(
                    libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                    "the unprivileged child failed (status {status:#x}; 1 is a panic in the test body, 2 is a failure to drop privileges): its output is above"
                );
            }
        }
    }

    pub(super) fn link(target: &Path, link: &Path) {
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    pub(super) fn runner_is_the_system() -> bool {
        // SAFETY: geteuid takes no arguments and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }

    pub(super) fn file_link(target: &Path, link: &Path) {
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    pub(super) fn fifo(at: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(at.as_os_str().as_bytes()).unwrap();
        // SAFETY: `path` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    }

    pub(super) fn system_scratch() -> PathBuf {
        PathBuf::from("/tmp")
    }
}

#[cfg(windows)]
mod platform {
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::{Path, PathBuf};

    use windows::core::Owned;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::{
        CreateRestrictedToken, DuplicateTokenEx, SecurityImpersonation, TokenImpersonation, DISABLE_MAX_PRIVILEGE,
        SE_BACKUP_NAME, SE_RESTORE_NAME, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_IMPERSONATE,
        TOKEN_PRIVILEGES_ATTRIBUTES, TOKEN_QUERY,
    };
    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, READ_CONTROL, WRITE_OWNER,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken, SetThreadToken};

    use super::super::trail::Owner;

    /// `S-1-5-32-545`, the `Users` group: a principal that is not the system.
    const USERS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 33, 2, 0, 0];

    /// `S-1-5-32-544`, the `Administrators` group.
    const ADMINISTRATORS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];

    /// `path` itself (a link, not what it points at), open with `rights`.
    fn open_itself(path: &Path, rights: u32) -> std::fs::File {
        std::fs::OpenOptions::new()
            .access_mode(rights)
            .share_mode(7)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(path)
            .unwrap_or_else(|err| panic!("open {path:?} for its owner: {err}"))
    }

    pub(super) fn is_the_systems(path: &Path) -> bool {
        let file = open_itself(path, READ_CONTROL.0);
        matches!(super::super::windows::owner_of(&file).unwrap(), Owner::Privileged)
    }

    pub(super) fn obey_access_lists() {
        for name in [SE_BACKUP_NAME, SE_RESTORE_NAME] {
            super::super::windows::set_privilege(name, TOKEN_PRIVILEGES_ATTRIBUTES(0)).unwrap();
        }
    }

    pub(super) fn give_to_this_account(path: &Path) {
        let me = crate::account::current_user().unwrap();
        super::super::windows::set_owner(&open_itself(path, WRITE_OWNER.0), &me)
            .unwrap_or_else(|err| panic!("give {path:?} to this account: {err}"));
    }

    pub(super) fn give_to_administrators(path: &Path) {
        super::super::windows::set_owner(&open_itself(path, WRITE_OWNER.0), &ADMINISTRATORS)
            .unwrap_or_else(|err| panic!("give {path:?} to Administrators: {err}"));
    }

    pub(super) fn own(path: &Path) {
        let file = open_itself(path, READ_CONTROL.0 | WRITE_OWNER.0);
        if matches!(super::super::windows::owner_of(&file).unwrap(), Owner::User(_)) {
            return;
        }
        // An elevated token's files belong to Administrators; giving one away takes the restore privilege.
        super::super::windows::enable_restore_privilege()
            .expect("enable the restore privilege (a token without it cannot give a file to another owner)");
        super::super::windows::set_owner(&file, &USERS)
            .unwrap_or_else(|err| panic!("give {path:?} to the Users group: {err}"));
    }

    /// Whether the files this process makes belong to the system: an elevated token's belong to Administrators.
    pub(super) fn runner_is_the_system() -> bool {
        let path = std::env::temp_dir().join(format!("hole-dir-owner-probe-{}", std::process::id()));
        std::fs::File::create(&path).expect("a file to read the owner of");
        let system = is_the_systems(&path);
        std::fs::remove_file(&path).expect("remove the probe");
        system
    }

    pub(super) fn icacls(dir: &Path, args: &[&str]) {
        let changed = std::process::Command::new("icacls")
            .arg(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(changed.status.success(), "icacls {args:?}: {changed:?}");
    }

    pub(super) fn file_link(target: &Path, link: &Path) {
        std::os::windows::fs::symlink_file(target, link).unwrap();
    }

    pub(super) fn link(target: &Path, link: &Path) {
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(made.status.success(), "mklink /J: {made:?}");
    }

    /// `C:\Users\Public`: the system's, and writable by every interactive user.
    pub(super) fn system_scratch() -> PathBuf {
        PathBuf::from(std::env::var_os("PUBLIC").expect("PUBLIC names the shared profile folder"))
    }

    pub(super) fn as_unprivileged_thread<R: Send>(f: impl FnOnce() -> R + Send) -> R {
        std::thread::scope(|scope| {
            let ran = scope
                .spawn(|| {
                    // The thread ends when `f` returns, and takes its token with it: nothing to revert.
                    restrict_this_thread();
                    f()
                })
                .join();
            ran.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        })
    }

    /// The calling thread runs as a copy of the process token with every privilege removed.
    /// Panics if the token cannot be built or applied: a test of the unprivileged reader has no meaning without it.
    fn restrict_this_thread() {
        // SAFETY: every out-pointer names a live local; each handle is owned and closed on drop.
        unsafe {
            let mut process = HANDLE::default();
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY,
                &mut process,
            )
            .expect("OpenProcessToken");
            let process = Owned::new(process);

            let mut restricted = HANDLE::default();
            CreateRestrictedToken(*process, DISABLE_MAX_PRIVILEGE, None, None, None, &mut restricted)
                .expect("CreateRestrictedToken");
            let restricted = Owned::new(restricted);

            let mut impersonation = HANDLE::default();
            DuplicateTokenEx(
                *restricted,
                TOKEN_IMPERSONATE | TOKEN_QUERY,
                None,
                SecurityImpersonation,
                TokenImpersonation,
                &mut impersonation,
            )
            .expect("DuplicateTokenEx");
            let impersonation = Owned::new(impersonation);

            // The thread keeps its own reference to the token; closing ours afterwards is fine.
            SetThreadToken(None, Some(*impersonation)).expect("SetThreadToken");
        }
    }
}
