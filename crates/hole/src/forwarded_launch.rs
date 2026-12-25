//! The running app's answer to a launch forwarded to it.

use hole::single_instance::{Forward, LaunchIntake, LaunchKind};

/// Answers the launch whose argv is `argv`, as `intake` allows: queues `open_dashboard` through `on_main_thread`, or
/// does nothing for a launch that asked for no dashboard (an autostart entry landing on a running app). Declines the
/// launch when the job cannot be queued, since the event loop is then gone.
pub(crate) fn answer(
    intake: &LaunchIntake,
    argv: &[String],
    on_main_thread: impl FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<()>,
    open_dashboard: impl FnOnce() + Send + 'static,
) -> Forward {
    let kind = if crate::cli::show_dashboard_from_argv(argv) {
        LaunchKind::Dashboard
    } else {
        LaunchKind::Quiet
    };
    intake.admit(kind, || match kind {
        LaunchKind::Quiet => Forward::Taken,
        LaunchKind::Dashboard => match on_main_thread(Box::new(open_dashboard)) {
            Ok(()) => Forward::Taken,
            Err(e) => {
                tracing::warn!(
                    error = &e as &dyn std::error::Error,
                    "single-instance: failed to dispatch to main thread"
                );
                Forward::Declined
            }
        },
    })
}

#[cfg(test)]
#[path = "forwarded_launch_tests.rs"]
mod forwarded_launch_tests;
