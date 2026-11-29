//! Bridge runtime diagnostics: the always-on ETW consumer and its sweep of
//! sessions a crashed run left behind.
//!
//! Both emit through the standard `tracing` subscriber, so what shows up in CI
//! also shows up in user bug reports via `hole bridge log`.

#[cfg(target_os = "windows")]
pub mod etw;
#[cfg(target_os = "windows")]
pub mod etw_sweep;
