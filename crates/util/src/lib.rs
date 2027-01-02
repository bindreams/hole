//! Small cross-platform utilities shared across the workspace.
//!
//! - `account` — the user this process runs as, by SID (Windows).
//! - [`dir`] — a directory opened without following a symlink, and file
//!   operations by name inside it, for a privileged writer in a directory
//!   another principal can write.
//! - [`error`] — walks over an error's causes (`chain`, `links`),
//!   predicates over them (`find`, `raw_os_error`), and `first_failure` for
//!   two steps that both failed.
//! - [`ownership`] — generic `lchown(2)` primitive (macOS; a no-op elsewhere).
//! - [`parse_error`] — content-safe classification of a `serde_json` parse
//!   failure, so an error that quotes its input never reaches a log.
//! - [`port_alloc`] — ephemeral port allocation with multi-transport
//!   verification and retry around Windows bind races.
//! - [`redact`] — process-global registry of literals that must never reach
//!   a log, plus the byte-level writer that enforces it.
//! - [`retry`] — exponential-backoff retry helpers + transient-error
//!   predicates (`is_bind_race` / `is_file_contention`).
//! - [`shell`] — quoting for a command a POSIX shell reads.
//! - `system_tool` — absolute paths for the OS tools Hole spawns, so a
//!   bare program name is never resolved through `PATH` or the working
//!   directory.
//! - [`syn_budget`] — a TCP connect whose SYN-retransmission budget is
//!   chosen deliberately, so a refusal-vs-timeout verdict is observable on
//!   Windows without racing the OS's own refusal cost.
//! - [`versioned_file`] — one type for every state file read back across a
//!   restart: ordered migration chain, one rule for a file it cannot read.
//!
//! Apache-2.0 (unlike Hole's own GPL crates) so the Apache plugin world
//! (`garter`/`galoshes`/`plugin-e2e`) can depend on it alongside Hole's GPL
//! crates without license friction. Nothing here is Hole- or
//! shadowsocks-specific.

#[cfg(windows)]
pub mod account;
pub mod dir;
pub mod error;
pub mod ownership;
pub mod parse_error;
pub mod port_alloc;
pub mod redact;
pub mod retry;
pub mod shell;
pub mod syn_budget;
#[cfg(any(target_os = "macos", windows))]
pub mod system_tool;
pub mod unpacked_ex_ray;
pub mod versioned_file;

// Install the workspace test subscriber + panic hook. The dev-dep is gated on
// cfg(test) because it isn't linked in non-test builds.
#[cfg(test)]
hole_test_observability::register!();

#[cfg(test)]
fn main() {
    skuld::run_all();
}
