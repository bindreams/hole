//! The limit belongs to the process, so each test sets and reads it in a child: this test binary, re-executed.

use rlimit::Resource;

const CHILD_ENV: &str = "HOLE_BRIDGE_DESCRIPTOR_LIMIT_CHILD";
/// Precedes the soft limit the child reads back.
const ANSWER: &str = "soft-limit-after-raise=";

/// Child-side entry, dispatched from `lib.rs`'s test `main` before skuld initializes.
pub(crate) fn maybe_run() {
    let Ok(limits) = std::env::var(CHILD_ENV) else { return };
    let (soft, hard) = limits.split_once(':').expect("soft:hard");
    let number = |s: &str| s.parse::<u64>().expect("a limit");
    Resource::NOFILE
        .set(number(soft), number(hard))
        .expect("lower the limits");

    super::raise();

    println!("{ANSWER}{}", Resource::NOFILE.get().expect("read the limit").0);
    std::process::exit(0);
}

/// The soft limit of a process that starts with `soft` and `hard`, after `raise`.
#[allow(clippy::disallowed_methods)] // re-execs the test binary itself, not an OS tool
fn soft_limit_after_raise(soft: u64, hard: u64) -> u64 {
    let output = std::process::Command::new(std::env::current_exe().expect("current_exe"))
        .env(CHILD_ENV, format!("{soft}:{hard}"))
        .output()
        .expect("spawn the child");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let answer = stdout.lines().find_map(|line| line.strip_prefix(ANSWER));
    let Some(answer) = answer.filter(|_| output.status.success()) else {
        panic!(
            "the child failed: {}\nstdout: {stdout}\nstderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    };
    answer.parse().expect("a limit")
}

/// The most the system lets a process with this hard limit ask for.
fn most_allowed(hard: u64) -> u64 {
    #[cfg(target_os = "macos")]
    {
        // macOS refuses a soft limit above this, and its usual hard limit is "unlimited".
        hard.min(max_files_per_process())
    }
    #[cfg(not(target_os = "macos"))]
    {
        hard
    }
}

#[cfg(target_os = "macos")]
fn max_files_per_process() -> u64 {
    let mut value: libc::c_int = 0;
    let mut size = std::mem::size_of_val(&value);
    // SAFETY: the name is nul-terminated, and `value` and `size` describe one writable `c_int`.
    let status = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            std::ptr::from_mut(&mut value).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    assert_eq!(status, 0, "sysctl: {}", std::io::Error::last_os_error());
    u64::try_from(value).expect("a file count")
}

#[skuld::test]
fn raise_lifts_the_soft_limit() {
    let hard = Resource::NOFILE.get().expect("read the limit").1;
    let allowed = most_allowed(hard);
    assert!(allowed > 256, "precondition: no room above 256 (hard limit {hard})");

    assert_eq!(soft_limit_after_raise(256, hard), allowed);
}

#[skuld::test]
fn raise_stops_at_the_hard_limit() {
    assert_eq!(soft_limit_after_raise(256, 300), 300);
}
