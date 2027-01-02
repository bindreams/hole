use super::*;

/// launchd must start the swapped binary after an update, and must leave every other clean end alone. On Windows the
/// update's own process starts the service.
#[skuld::test]
fn service_end_exit_codes() {
    #[cfg(target_os = "macos")]
    let after_an_update = 75;
    #[cfg(target_os = "windows")]
    let after_an_update = 0;
    for (end, code) in [
        (ServiceEnd::Exit, 0),
        (ServiceEnd::NoReason, 0),
        (ServiceEnd::Signal, 0),
        (ServiceEnd::Cutover, after_an_update),
    ] {
        assert_eq!(end.exit_code(), code, "{end:?}");
    }
}

/// The transient block outlives only a restart that an update makes.
#[skuld::test]
fn only_an_update_keeps_the_session_s_block_for_the_next_bridge() {
    for (end, event) in [
        (ServiceEnd::Exit, SessionEvent::ProcessExiting),
        (ServiceEnd::NoReason, SessionEvent::ProcessExiting),
        (ServiceEnd::Signal, SessionEvent::ProcessExiting),
        (ServiceEnd::Cutover, SessionEvent::CutoverRestart),
    ] {
        assert_eq!(end.session_event(), event, "{end:?}");
    }
}
